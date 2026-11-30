#include "AuthService.hpp"

#include <memory>

#include "PasswordHasher.hpp"
#include "RefreshTokenGenerator.hpp"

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
                         ISessionRepository& sessionRepository,
                         const JwtManager& jwtManager,
                         LoginLimiter& loginLimiter,
                         std::chrono::seconds refreshTokenLifetime)
    : userRepository(userRepository),
      sessionRepository(sessionRepository),
      jwtManager(jwtManager),
      loginLimiter(loginLimiter),
      refreshTokenLifetime(refreshTokenLifetime)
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

    const std::lock_guard<std::mutex> lock(repositoryMutex);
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
    const std::int64_t now = LoginLimiter::currentEpochSeconds();
    const std::lock_guard<std::mutex> lock(repositoryMutex);

    std::unique_ptr<User> user = userRepository.findByEmail(email);

    if (user == nullptr) {
        if (loginLimiter.isBlocked(email)) {
            return resultWithStatus(AuthStatus::TooManyAttempts);
        }
        PasswordHasher::verify(timingProtectionHash(), password);
        loginLimiter.registerFailedAttempt(email);
        return resultWithStatus(AuthStatus::InvalidCredentials);
    }

    if (loginLimiter.isBlocked(*user, now)) {
        return resultWithStatus(AuthStatus::TooManyAttempts);
    }
    if (!user->verifyPassword(password)) {
        loginLimiter.registerFailedAttempt(*user, now);
        userRepository.update(*user);
        return resultWithStatus(AuthStatus::InvalidCredentials);
    }
    if (user->getIsBlocked()) {
        return resultWithStatus(AuthStatus::AccountBlocked);
    }

    if (user->getFailedLoginAttempts() != 0 || user->getLockedUntilEpochSeconds() != 0) {
        loginLimiter.registerSuccessfulLogin(*user);
        userRepository.update(*user);
    }

    AuthResult result = resultWithStatus(AuthStatus::Success);
    issueTokens(*user, result);
    return result;
}

AuthResult AuthService::refresh(const std::string& refreshToken)
{
    if (refreshToken.empty()) {
        return resultWithStatus(AuthStatus::InvalidToken);
    }

    const std::int64_t now = LoginLimiter::currentEpochSeconds();
    const std::string tokenHash = RefreshTokenGenerator::hashForStorage(refreshToken);

    const std::lock_guard<std::mutex> lock(repositoryMutex);

    const std::optional<Session> session = sessionRepository.findByTokenHash(tokenHash);
    if (!session.has_value() || session->isRevoked || session->expiresAtEpochSeconds <= now) {
        return resultWithStatus(AuthStatus::InvalidToken);
    }

    std::unique_ptr<User> user = userRepository.findByIdentifier(session->userIdentifier);
    if (user == nullptr) {
        return resultWithStatus(AuthStatus::InvalidToken);
    }
    if (user->getIsBlocked()) {
        return resultWithStatus(AuthStatus::AccountBlocked);
    }

    sessionRepository.revoke(session->identifier);  // a refresh token works only once

    AuthResult result = resultWithStatus(AuthStatus::Success);
    issueTokens(*user, result);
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
        const std::lock_guard<std::mutex> lock(repositoryMutex);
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

PermissionCheckResult AuthService::checkPermission(const std::string& token,
                                                   Permission permission,
                                                   std::optional<std::int64_t> targetIdentifier) const
{
    PermissionCheckResult result;

    const AuthResult verification = verifyToken(token);
    result.status = verification.status;
    if (verification.status != AuthStatus::Success) {
        return result;
    }
    result.userIdentifier = verification.userIdentifier;
    result.role = verification.role;

    if (PermissionService::isUserTargeted(permission)) {
        const std::int64_t target = targetIdentifier.value_or(verification.userIdentifier);
        result.isAllowed = PermissionService::canActOnUser(verification.role,
                                                           verification.userIdentifier,
                                                           permission,
                                                           target);
    } else {
        result.isAllowed = PermissionService::hasPermission(verification.role, permission);
    }
    return result;
}

AuthStatus AuthService::logout(const std::string& token)
{
    const AuthResult verification = verifyToken(token);
    if (verification.status != AuthStatus::Success) {
        return verification.status;
    }

    const std::lock_guard<std::mutex> lock(repositoryMutex);
    std::unique_ptr<User> user = userRepository.findByIdentifier(verification.userIdentifier);
    if (user == nullptr) {
        return AuthStatus::UserNotFound; // GCOVR_EXCL_LINE deleted between two queries
    }
    user->incrementTokenVersion();
    userRepository.update(*user);
    sessionRepository.revokeAllForUser(user->getIdentifier());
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
        return resultWithStatus(AuthStatus::Forbidden); // GCOVR_EXCL_LINE every role may change its own password
    }
    if (newPassword.size() < User::minimumPasswordLength) {
        return resultWithStatus(AuthStatus::InvalidInput);
    }

    const std::lock_guard<std::mutex> lock(repositoryMutex);
    std::unique_ptr<User> user = userRepository.findByIdentifier(verification.userIdentifier);
    if (user == nullptr) {
        return resultWithStatus(AuthStatus::UserNotFound); // GCOVR_EXCL_LINE deleted between two queries
    }
    if (!user->changePassword(oldPassword, newPassword)) {
        return resultWithStatus(AuthStatus::InvalidCredentials);
    }
    userRepository.update(*user);
    sessionRepository.revokeAllForUser(user->getIdentifier());

    AuthResult result = resultWithStatus(AuthStatus::Success);
    issueTokens(*user, result);  // the old tokens are no longer valid
    return result;
}

AuthStatus AuthService::revokeTokens(const std::string& token, std::int64_t targetIdentifier)
{
    const AuthResult verification = verifyToken(token);
    if (verification.status != AuthStatus::Success) {
        return verification.status;
    }
    if (targetIdentifier == verification.userIdentifier) {
        return logout(token);
    }
    return runAdminAction(token, targetIdentifier, Permission::RevokeAccess);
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

UserListResult AuthService::listUsers(const std::string& adminToken) const
{
    UserListResult result;

    const AuthResult verification = verifyToken(adminToken);
    result.status = verification.status;
    if (verification.status != AuthStatus::Success) {
        return result;
    }
    if (!PermissionService::hasPermission(verification.role, Permission::ListUsers)) {
        result.status = AuthStatus::Forbidden;
        return result;
    }

    const std::lock_guard<std::mutex> lock(repositoryMutex);
    result.users = userRepository.findAll();
    return result;
}

bool AuthService::isDatabaseAvailable() const
{
    const std::lock_guard<std::mutex> lock(repositoryMutex);
    return userRepository.checkConnection();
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

    const std::lock_guard<std::mutex> lock(repositoryMutex);
    std::unique_ptr<User> actor = userRepository.findByIdentifier(verification.userIdentifier);
    const Admin* admin = dynamic_cast<const Admin*>(actor.get());
    if (admin == nullptr) {
        return AuthStatus::Forbidden; // GCOVR_EXCL_LINE role changed between two queries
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
    if (permission != Permission::UnblockUser) {
        sessionRepository.revokeAllForUser(target->getIdentifier());
    }
    return AuthStatus::Success;
}

void AuthService::issueTokens(const User& user, AuthResult& result)
{
    const std::string refreshToken = RefreshTokenGenerator::generate();
    const std::int64_t expiresAt = LoginLimiter::currentEpochSeconds() + refreshTokenLifetime.count();
    sessionRepository.create(user.getIdentifier(),
                             RefreshTokenGenerator::hashForStorage(refreshToken),
                             expiresAt);

    result.token = jwtManager.createToken(user);
    result.refreshToken = refreshToken;
    result.userIdentifier = user.getIdentifier();
    result.role = user.getRole();
}
