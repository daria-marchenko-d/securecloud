#include "AuthService.hpp"

#include <memory>

#include "PasswordHasher.hpp"

namespace {

bool isValidEmail(const std::string& email)
{
    const std::size_t atPosition = email.find('@');
    return atPosition != std::string::npos
        && atPosition > 0
        && atPosition < email.size() - 1
        && email.size() <= 254;
}

// Used when the email is unknown, so the answer takes as long as for a wrong password.
const std::string& timingProtectionHash()
{
    static const std::string hash = PasswordHasher::hash("timing-protection-password");
    return hash;
}

AuthResult resultWithStatus(AuthStatus status)
{
    AuthResult result;
    result.status = status;
    return result;
}

}

AuthService::AuthService(IUserRepository& userRepository,
                         const JwtManager& jwtManager,
                         LoginLimiter& loginLimiter)
    : userRepository(userRepository),
      jwtManager(jwtManager),
      loginLimiter(loginLimiter)
{
}

AuthResult AuthService::registerUser(const std::string& email,
                                     const std::string& password,
                                     const std::string& firstName,
                                     const std::string& lastName)
{
    if (!isValidEmail(email) || firstName.empty() || lastName.empty()
        || password.size() < User::minimumPasswordLength) {
        return resultWithStatus(AuthStatus::InvalidInput);
    }

    const std::string passwordHash = PasswordHasher::hash(password);
    User newUser(0, email, passwordHash, Role::User, firstName, lastName);

    const std::lock_guard<std::mutex> lock(userRepositoryMutex);
    if (userRepository.existsByEmail(email)) {
        return resultWithStatus(AuthStatus::EmailAlreadyUsed);
    }

    AuthResult result = resultWithStatus(AuthStatus::Success);
    result.userIdentifier = userRepository.create(newUser);
    result.role = Role::User;
    return result;
}

AuthResult AuthService::login(const std::string& email, const std::string& password)
{
    if (loginLimiter.isBlocked(email)) {
        return resultWithStatus(AuthStatus::TooManyAttempts);
    }

    std::unique_ptr<User> user;
    {
        const std::lock_guard<std::mutex> lock(userRepositoryMutex);
        user = userRepository.findByEmail(email);
    }

    if (user == nullptr) {
        PasswordHasher::verify(timingProtectionHash(), password);
        loginLimiter.registerFailedAttempt(email);
        return resultWithStatus(AuthStatus::InvalidCredentials);
    }
    if (!user->verifyPassword(password)) {
        loginLimiter.registerFailedAttempt(email);
        return resultWithStatus(AuthStatus::InvalidCredentials);
    }
    if (user->getIsBlocked()) {
        return resultWithStatus(AuthStatus::AccountBlocked);
    }

    loginLimiter.registerSuccessfulLogin(email);

    AuthResult result = resultWithStatus(AuthStatus::Success);
    result.token = jwtManager.createToken(*user);
    result.userIdentifier = user->getIdentifier();
    result.role = user->getRole();
    return result;
}

AuthResult AuthService::verifyToken(const std::string& token) const
{
    const std::optional<TokenClaims> claims = jwtManager.verifyToken(token);
    if (!claims.has_value()) {
        return resultWithStatus(AuthStatus::InvalidToken);
    }

    std::unique_ptr<User> user;
    {
        const std::lock_guard<std::mutex> lock(userRepositoryMutex);
        user = userRepository.findByIdentifier(claims->userIdentifier);
    }

    if (user == nullptr || user->getTokenVersion() != claims->tokenVersion) {
        return resultWithStatus(AuthStatus::InvalidToken);
    }
    if (user->getIsBlocked()) {
        return resultWithStatus(AuthStatus::AccountBlocked);
    }

    AuthResult result = resultWithStatus(AuthStatus::Success);
    result.userIdentifier = user->getIdentifier();
    result.role = user->getRole();
    return result;
}

AuthStatus AuthService::logout(const std::string& token)
{
    const AuthResult verification = verifyToken(token);
    if (verification.status != AuthStatus::Success) {
        return verification.status;
    }

    const std::lock_guard<std::mutex> lock(userRepositoryMutex);
    std::unique_ptr<User> user = userRepository.findByIdentifier(verification.userIdentifier);
    if (user == nullptr) {
        return AuthStatus::UserNotFound;
    }
    user->incrementTokenVersion();
    userRepository.update(*user);
    return AuthStatus::Success;
}

AuthResult AuthService::changePassword(const std::string& token,
                                       const std::string& oldPassword,
                                       const std::string& newPassword)
{
    const AuthResult verification = verifyToken(token);
    if (verification.status != AuthStatus::Success) {
        return verification;
    }
    if (!PermissionService::canActOnUser(verification.role,
                                         verification.userIdentifier,
                                         Permission::ChangeOwnPassword,
                                         verification.userIdentifier)) {
        return resultWithStatus(AuthStatus::Forbidden);
    }
    if (newPassword.size() < User::minimumPasswordLength) {
        return resultWithStatus(AuthStatus::InvalidInput);
    }

    const std::lock_guard<std::mutex> lock(userRepositoryMutex);
    std::unique_ptr<User> user = userRepository.findByIdentifier(verification.userIdentifier);
    if (user == nullptr) {
        return resultWithStatus(AuthStatus::UserNotFound);
    }
    if (!user->changePassword(oldPassword, newPassword)) {
        return resultWithStatus(AuthStatus::InvalidCredentials);
    }
    userRepository.update(*user);

    AuthResult result = resultWithStatus(AuthStatus::Success);
    result.token = jwtManager.createToken(*user);  // the old token is no longer valid
    result.userIdentifier = user->getIdentifier();
    result.role = user->getRole();
    return result;
}

AuthStatus AuthService::blockUser(const std::string& adminToken, std::int64_t targetIdentifier)
{
    return runAdminAction(adminToken, targetIdentifier, Permission::BlockUser);
}

AuthStatus AuthService::unblockUser(const std::string& adminToken, std::int64_t targetIdentifier)
{
    return runAdminAction(adminToken, targetIdentifier, Permission::UnblockUser);
}

AuthStatus AuthService::revokeAccess(const std::string& adminToken, std::int64_t targetIdentifier)
{
    return runAdminAction(adminToken, targetIdentifier, Permission::RevokeAccess);
}

AuthStatus AuthService::runAdminAction(const std::string& adminToken,
                                       std::int64_t targetIdentifier,
                                       Permission permission)
{
    const AuthResult verification = verifyToken(adminToken);
    if (verification.status != AuthStatus::Success) {
        return verification.status;
    }
    if (!PermissionService::canActOnUser(verification.role,
                                         verification.userIdentifier,
                                         permission,
                                         targetIdentifier)) {
        return AuthStatus::Forbidden;
    }

    const std::lock_guard<std::mutex> lock(userRepositoryMutex);
    std::unique_ptr<User> actor = userRepository.findByIdentifier(verification.userIdentifier);
    const Admin* admin = dynamic_cast<const Admin*>(actor.get());
    if (admin == nullptr) {
        return AuthStatus::Forbidden;
    }

    std::unique_ptr<User> target = userRepository.findByIdentifier(targetIdentifier);
    if (target == nullptr) {
        return AuthStatus::UserNotFound;
    }

    if (permission == Permission::BlockUser) {
        admin->blockUser(*target);
    } else if (permission == Permission::UnblockUser) {
        admin->unblockUser(*target);
    } else {
        admin->revokeAccess(*target);
    }
    userRepository.update(*target);
    return AuthStatus::Success;
}
