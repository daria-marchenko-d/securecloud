#include <gtest/gtest.h>

#include <chrono>

#include "AuthTestEnvironment.hpp"
#include "RefreshTokenGenerator.hpp"

// ---------- registration ----------

TEST(AuthServiceRegisterTest, NewUserIsCreatedWithUserRole)
{
    AuthTestEnvironment environment;
    const AuthResult result = environment.authService.registerUser(
        "dari@test.com", "UserPassword123", "Dari", "Marchenko");

    EXPECT_EQ(result.status, AuthStatus::Success);
    EXPECT_GT(result.userIdentifier, 0);
    const auto stored = environment.userRepository.findByEmail("dari@test.com");
    ASSERT_NE(stored, nullptr);
    EXPECT_EQ(stored->getRole(), Role::User);
    EXPECT_NE(stored->getPasswordHash(), "UserPassword123");
}

TEST(AuthServiceRegisterTest, InvalidInputIsRejected)
{
    AuthTestEnvironment environment;
    AuthService& service = environment.authService;
    EXPECT_EQ(service.registerUser("no-at-sign", "UserPassword123", "A", "B").status,
              AuthStatus::InvalidInput);
    EXPECT_EQ(service.registerUser("@test.com", "UserPassword123", "A", "B").status,
              AuthStatus::InvalidInput);
    EXPECT_EQ(service.registerUser("a@test.com", "short", "A", "B").status,
              AuthStatus::InvalidInput);
    EXPECT_EQ(service.registerUser("a@test.com", "UserPassword123", "", "B").status,
              AuthStatus::InvalidInput);
    EXPECT_EQ(service.registerUser("a@test.com", "UserPassword123", "A", "").status,
              AuthStatus::InvalidInput);
}

TEST(AuthServiceRegisterTest, SameEmailTwiceIsRejected)
{
    AuthTestEnvironment environment;
    environment.registerUser("dari@test.com");
    EXPECT_EQ(environment.authService.registerUser(
                  "dari@test.com", "UserPassword123", "A", "B").status,
              AuthStatus::EmailAlreadyUsed);
}

// ---------- login and brute force protection ----------

TEST(AuthServiceLoginTest, CorrectPasswordGivesTokens)
{
    AuthTestEnvironment environment;
    const std::int64_t identifier = environment.registerUser("dari@test.com");

    const AuthResult result = environment.loginUser("dari@test.com");
    EXPECT_EQ(result.status, AuthStatus::Success);
    EXPECT_FALSE(result.token.empty());
    EXPECT_EQ(result.refreshToken.size(), 64u);
    EXPECT_EQ(result.userIdentifier, identifier);
    EXPECT_EQ(result.role, Role::User);
    EXPECT_EQ(environment.sessionRepository.activeSessionCount(identifier), 1);
}

TEST(AuthServiceLoginTest, AdminLoginGivesAdminRole)
{
    AuthTestEnvironment environment;
    EXPECT_EQ(environment.loginAdmin().role, Role::Admin);
}

TEST(AuthServiceLoginTest, WrongPasswordAndUnknownEmailGiveSameAnswer)
{
    AuthTestEnvironment environment;
    environment.registerUser("dari@test.com");
    EXPECT_EQ(environment.authService.login("dari@test.com", "WrongPassword123").status,
              AuthStatus::InvalidCredentials);
    EXPECT_EQ(environment.authService.login("nobody@test.com", "WrongPassword123").status,
              AuthStatus::InvalidCredentials);
}

TEST(AuthServiceLoginTest, KnownUserIsLockedInStorageAfterFailedAttempts)
{
    AuthTestEnvironment environment;
    environment.registerUser("dari@test.com");
    for (int attempt = 0; attempt < 3; ++attempt) {
        environment.authService.login("dari@test.com", "WrongPassword123");
    }

    // even the correct password is refused while locked
    EXPECT_EQ(environment.loginUser("dari@test.com").status, AuthStatus::TooManyAttempts);
    const auto stored = environment.userRepository.findByEmail("dari@test.com");
    EXPECT_GT(stored->getLockedUntilEpochSeconds(), LoginLimiter::currentEpochSeconds());
}

TEST(AuthServiceLoginTest, LockSurvivesNewServiceInstance)
{
    AuthTestEnvironment environment;
    environment.registerUser("dari@test.com");
    for (int attempt = 0; attempt < 3; ++attempt) {
        environment.authService.login("dari@test.com", "WrongPassword123");
    }

    // a second service (as after a restart) reads the lock from the same storage
    LoginLimiter newLimiter(3, std::chrono::minutes(15), std::chrono::minutes(15));
    AuthService restartedService(environment.userRepository, environment.sessionRepository,
                                 environment.jwtManager, newLimiter);
    EXPECT_EQ(restartedService.login("dari@test.com", environment.userPassword).status,
              AuthStatus::TooManyAttempts);
}

TEST(AuthServiceLoginTest, SuccessfulLoginClearsFailedAttempts)
{
    AuthTestEnvironment environment;
    environment.registerUser("dari@test.com");
    environment.authService.login("dari@test.com", "WrongPassword123");
    EXPECT_EQ(environment.userRepository.findByEmail("dari@test.com")->getFailedLoginAttempts(), 1);

    EXPECT_EQ(environment.loginUser("dari@test.com").status, AuthStatus::Success);
    EXPECT_EQ(environment.userRepository.findByEmail("dari@test.com")->getFailedLoginAttempts(), 0);
}

TEST(AuthServiceLoginTest, UnknownEmailIsLockedInMemory)
{
    AuthTestEnvironment environment;
    for (int attempt = 0; attempt < 3; ++attempt) {
        environment.authService.login("nobody@test.com", "WrongPassword123");
    }
    EXPECT_EQ(environment.authService.login("nobody@test.com", "WrongPassword123").status,
              AuthStatus::TooManyAttempts);
}

TEST(AuthServiceLoginTest, BlockedUserCannotLogin)
{
    AuthTestEnvironment environment;
    const std::int64_t identifier = environment.registerUser("dari@test.com");
    const std::string adminToken = environment.loginAdmin().token;
    ASSERT_EQ(environment.authService.blockUser(adminToken, identifier), AuthStatus::Success);

    EXPECT_EQ(environment.loginUser("dari@test.com").status, AuthStatus::AccountBlocked);
}

// ---------- token validation ----------

TEST(AuthServiceVerifyTest, ValidTokenGivesUserAndRole)
{
    AuthTestEnvironment environment;
    const std::int64_t identifier = environment.registerUser("dari@test.com");
    const AuthResult verification =
        environment.authService.verifyToken(environment.loginUser("dari@test.com").token);

    EXPECT_EQ(verification.status, AuthStatus::Success);
    EXPECT_EQ(verification.userIdentifier, identifier);
    EXPECT_EQ(verification.role, Role::User);
}

TEST(AuthServiceVerifyTest, GarbageTokenIsRejected)
{
    AuthTestEnvironment environment;
    EXPECT_EQ(environment.authService.verifyToken("garbage").status, AuthStatus::InvalidToken);
}

TEST(AuthServiceVerifyTest, BlockedUserWithCurrentTokenVersionIsRefused)
{
    AuthTestEnvironment environment;
    environment.registerUser("dari@test.com");
    const std::string token = environment.loginUser("dari@test.com").token;

    auto stored = environment.userRepository.findByEmail("dari@test.com");
    stored->setIsBlocked(true);  // blocked directly in storage, token version unchanged
    environment.userRepository.update(*stored);

    EXPECT_EQ(environment.authService.verifyToken(token).status, AuthStatus::AccountBlocked);
}

// ---------- refresh tokens (sessions table) ----------

TEST(AuthServiceRefreshTest, RefreshGivesNewTokensAndOldRefreshTokenWorksOnce)
{
    AuthTestEnvironment environment;
    const std::int64_t identifier = environment.registerUser("dari@test.com");
    const AuthResult login = environment.loginUser("dari@test.com");

    const AuthResult refreshed = environment.authService.refresh(login.refreshToken);
    EXPECT_EQ(refreshed.status, AuthStatus::Success);
    EXPECT_NE(refreshed.refreshToken, login.refreshToken);
    EXPECT_EQ(refreshed.userIdentifier, identifier);
    EXPECT_EQ(environment.authService.verifyToken(refreshed.token).status, AuthStatus::Success);

    EXPECT_EQ(environment.authService.refresh(login.refreshToken).status, AuthStatus::InvalidToken);
    EXPECT_EQ(environment.sessionRepository.activeSessionCount(identifier), 1);
}

TEST(AuthServiceRefreshTest, EmptyOrUnknownRefreshTokenIsRejected)
{
    AuthTestEnvironment environment;
    EXPECT_EQ(environment.authService.refresh("").status, AuthStatus::InvalidToken);
    EXPECT_EQ(environment.authService.refresh("unknown").status, AuthStatus::InvalidToken);
}

TEST(AuthServiceRefreshTest, ExpiredRefreshTokenIsRejected)
{
    AuthTestEnvironment environment(std::chrono::seconds(0));
    environment.registerUser("dari@test.com");
    const AuthResult login = environment.loginUser("dari@test.com");
    EXPECT_EQ(environment.authService.refresh(login.refreshToken).status, AuthStatus::InvalidToken);
}

TEST(AuthServiceRefreshTest, LogoutRevokesRefreshToken)
{
    AuthTestEnvironment environment;
    environment.registerUser("dari@test.com");
    const AuthResult login = environment.loginUser("dari@test.com");
    ASSERT_EQ(environment.authService.logout(login.token), AuthStatus::Success);

    EXPECT_EQ(environment.authService.refresh(login.refreshToken).status, AuthStatus::InvalidToken);
}

TEST(AuthServiceRefreshTest, BlockedUserCannotRefresh)
{
    AuthTestEnvironment environment;
    environment.registerUser("dari@test.com");
    const AuthResult login = environment.loginUser("dari@test.com");

    auto stored = environment.userRepository.findByEmail("dari@test.com");
    stored->setIsBlocked(true);  // session left active on purpose
    environment.userRepository.update(*stored);

    EXPECT_EQ(environment.authService.refresh(login.refreshToken).status, AuthStatus::AccountBlocked);
}

TEST(AuthServiceRefreshTest, DeletedUserCannotRefresh)
{
    AuthTestEnvironment environment;
    const std::int64_t missingUser = 999;  // session of a user that no longer exists
    const std::string token = "orphan-refresh-token";
    environment.sessionRepository.create(missingUser,
                                         RefreshTokenGenerator::hashForStorage(token),
                                         LoginLimiter::currentEpochSeconds() + 60);
    EXPECT_EQ(environment.authService.refresh(token).status, AuthStatus::InvalidToken);
}

// ---------- permissions ----------

TEST(AuthServicePermissionTest, UserMaySendMessageButNotBlock)
{
    AuthTestEnvironment environment;
    environment.registerUser("dari@test.com");
    const std::string token = environment.loginUser("dari@test.com").token;

    const PermissionCheckResult message =
        environment.authService.checkPermission(token, Permission::SendMessage, std::nullopt);
    EXPECT_EQ(message.status, AuthStatus::Success);
    EXPECT_TRUE(message.isAllowed);

    EXPECT_FALSE(environment.authService.checkPermission(
        token, Permission::BlockUser, environment.adminIdentifier).isAllowed);
    EXPECT_FALSE(environment.authService.checkPermission(
        token, Permission::ListUsers, std::nullopt).isAllowed);
}

TEST(AuthServicePermissionTest, OwnActionDefaultsToYourself)
{
    AuthTestEnvironment environment;
    const std::int64_t identifier = environment.registerUser("dari@test.com");
    const std::string token = environment.loginUser("dari@test.com").token;

    EXPECT_TRUE(environment.authService.checkPermission(
        token, Permission::ChangeOwnPassword, std::nullopt).isAllowed);
    EXPECT_FALSE(environment.authService.checkPermission(
        token, Permission::ChangeOwnPassword, identifier + 100).isAllowed);
}

TEST(AuthServicePermissionTest, AdminMayBlockOthersButNotSelf)
{
    AuthTestEnvironment environment;
    const std::int64_t identifier = environment.registerUser("dari@test.com");
    const std::string adminToken = environment.loginAdmin().token;

    EXPECT_TRUE(environment.authService.checkPermission(
        adminToken, Permission::BlockUser, identifier).isAllowed);
    EXPECT_FALSE(environment.authService.checkPermission(
        adminToken, Permission::BlockUser, environment.adminIdentifier).isAllowed);
}

TEST(AuthServicePermissionTest, InvalidTokenIsRejected)
{
    AuthTestEnvironment environment;
    EXPECT_EQ(environment.authService.checkPermission(
                  "garbage", Permission::SendMessage, std::nullopt).status,
              AuthStatus::InvalidToken);
}

// ---------- logout, password change, revoke ----------

TEST(AuthServiceLogoutTest, LogoutInvalidatesEveryToken)
{
    AuthTestEnvironment environment;
    environment.registerUser("dari@test.com");
    const std::string firstToken = environment.loginUser("dari@test.com").token;
    const std::string secondToken = environment.loginUser("dari@test.com").token;

    EXPECT_EQ(environment.authService.logout(firstToken), AuthStatus::Success);
    EXPECT_EQ(environment.authService.verifyToken(firstToken).status, AuthStatus::InvalidToken);
    EXPECT_EQ(environment.authService.verifyToken(secondToken).status, AuthStatus::InvalidToken);
    EXPECT_EQ(environment.authService.logout(firstToken), AuthStatus::InvalidToken);
}

TEST(AuthServicePasswordTest, ChangePasswordGivesNewTokensAndInvalidatesOldOnes)
{
    AuthTestEnvironment environment;
    environment.registerUser("dari@test.com");
    const AuthResult login = environment.loginUser("dari@test.com");

    const AuthResult changed = environment.authService.changePassword(
        login.token, environment.userPassword, "NewPassword12345");
    EXPECT_EQ(changed.status, AuthStatus::Success);
    EXPECT_EQ(environment.authService.verifyToken(changed.token).status, AuthStatus::Success);
    EXPECT_EQ(environment.authService.verifyToken(login.token).status, AuthStatus::InvalidToken);
    EXPECT_EQ(environment.authService.refresh(login.refreshToken).status, AuthStatus::InvalidToken);
    EXPECT_EQ(environment.authService.login("dari@test.com", "NewPassword12345").status,
              AuthStatus::Success);
}

TEST(AuthServicePasswordTest, WrongOldPasswordShortNewPasswordAndBadTokenAreRejected)
{
    AuthTestEnvironment environment;
    environment.registerUser("dari@test.com");
    const std::string token = environment.loginUser("dari@test.com").token;

    EXPECT_EQ(environment.authService.changePassword(token, "WrongPassword123", "NewPassword12345").status,
              AuthStatus::InvalidCredentials);
    EXPECT_EQ(environment.authService.changePassword(token, environment.userPassword, "short").status,
              AuthStatus::InvalidInput);
    EXPECT_EQ(environment.authService.changePassword("garbage", "a", "NewPassword12345").status,
              AuthStatus::InvalidToken);
}

TEST(AuthServiceRevokeTest, UserRevokesOwnTokens)
{
    AuthTestEnvironment environment;
    const std::int64_t identifier = environment.registerUser("dari@test.com");
    const std::string token = environment.loginUser("dari@test.com").token;

    EXPECT_EQ(environment.authService.revokeTokens(token, identifier), AuthStatus::Success);
    EXPECT_EQ(environment.authService.verifyToken(token).status, AuthStatus::InvalidToken);
}

TEST(AuthServiceRevokeTest, AdminRevokesTokensOfAnotherUser)
{
    AuthTestEnvironment environment;
    const std::int64_t identifier = environment.registerUser("dari@test.com");
    const AuthResult userLogin = environment.loginUser("dari@test.com");
    const std::string adminToken = environment.loginAdmin().token;

    EXPECT_EQ(environment.authService.revokeTokens(adminToken, identifier), AuthStatus::Success);
    EXPECT_EQ(environment.authService.verifyToken(userLogin.token).status, AuthStatus::InvalidToken);
    EXPECT_EQ(environment.authService.refresh(userLogin.refreshToken).status, AuthStatus::InvalidToken);
    // revoke does not block: the user can log in again
    EXPECT_EQ(environment.loginUser("dari@test.com").status, AuthStatus::Success);
}

TEST(AuthServiceRevokeTest, UserCannotRevokeAnotherUserAndBadTokenIsRejected)
{
    AuthTestEnvironment environment;
    environment.registerUser("dari@test.com");
    const std::string token = environment.loginUser("dari@test.com").token;

    EXPECT_EQ(environment.authService.revokeTokens(token, environment.adminIdentifier),
              AuthStatus::Forbidden);
    EXPECT_EQ(environment.authService.revokeTokens("garbage", 1), AuthStatus::InvalidToken);
}

// ---------- admin actions ----------

TEST(AuthServiceAdminTest, BlockThenUnblock)
{
    AuthTestEnvironment environment;
    const std::int64_t identifier = environment.registerUser("dari@test.com");
    const AuthResult userLogin = environment.loginUser("dari@test.com");
    const std::string adminToken = environment.loginAdmin().token;

    EXPECT_EQ(environment.authService.blockUser(adminToken, identifier), AuthStatus::Success);
    EXPECT_EQ(environment.authService.verifyToken(userLogin.token).status, AuthStatus::InvalidToken);
    EXPECT_EQ(environment.sessionRepository.activeSessionCount(identifier), 0);

    EXPECT_EQ(environment.authService.unblockUser(adminToken, identifier), AuthStatus::Success);
    EXPECT_EQ(environment.loginUser("dari@test.com").status, AuthStatus::Success);
}

TEST(AuthServiceAdminTest, RevokeAccessClosesSessions)
{
    AuthTestEnvironment environment;
    const std::int64_t identifier = environment.registerUser("dari@test.com");
    environment.loginUser("dari@test.com");
    const std::string adminToken = environment.loginAdmin().token;

    EXPECT_EQ(environment.authService.revokeAccess(adminToken, identifier), AuthStatus::Success);
    EXPECT_EQ(environment.sessionRepository.activeSessionCount(identifier), 0);
}

TEST(AuthServiceAdminTest, UserCannotRunAdminActions)
{
    AuthTestEnvironment environment;
    environment.registerUser("dari@test.com");
    const std::string token = environment.loginUser("dari@test.com").token;

    EXPECT_EQ(environment.authService.blockUser(token, environment.adminIdentifier),
              AuthStatus::Forbidden);
}

TEST(AuthServiceAdminTest, AdminCannotBlockSelfOrUnknownUser)
{
    AuthTestEnvironment environment;
    const std::string adminToken = environment.loginAdmin().token;

    EXPECT_EQ(environment.authService.blockUser(adminToken, environment.adminIdentifier),
              AuthStatus::Forbidden);
    EXPECT_EQ(environment.authService.blockUser(adminToken, 999), AuthStatus::UserNotFound);
    EXPECT_EQ(environment.authService.blockUser("garbage", 2), AuthStatus::InvalidToken);
}

TEST(AuthServiceAdminTest, AdminListsUsersAndUserCannot)
{
    AuthTestEnvironment environment;
    environment.registerUser("dari@test.com");

    const UserListResult adminList = environment.authService.listUsers(environment.loginAdmin().token);
    EXPECT_EQ(adminList.status, AuthStatus::Success);
    EXPECT_EQ(adminList.users.size(), 2u);

    EXPECT_EQ(environment.authService.listUsers(environment.loginUser("dari@test.com").token).status,
              AuthStatus::Forbidden);
    EXPECT_EQ(environment.authService.listUsers("garbage").status, AuthStatus::InvalidToken);
}

TEST(AuthServiceHealthTest, DatabaseAvailabilityIsReported)
{
    AuthTestEnvironment environment;
    EXPECT_TRUE(environment.authService.isDatabaseAvailable());
    environment.userRepository.isConnectionAvailable = false;
    EXPECT_FALSE(environment.authService.isDatabaseAvailable());
}
