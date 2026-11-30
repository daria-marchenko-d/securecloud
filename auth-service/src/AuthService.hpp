#pragma once

#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include "ISessionRepository.hpp"
#include "IUserRepository.hpp"
#include "JwtManager.hpp"
#include "LoginLimiter.hpp"
#include "PermissionService.hpp"
#include "User.hpp"

enum class AuthStatus {
    Success,
    InvalidInput,
    EmailAlreadyUsed,
    InvalidCredentials,
    AccountBlocked,
    TooManyAttempts,
    InvalidToken,
    Forbidden,
    UserNotFound
};

struct AuthResult {
    AuthStatus status = AuthStatus::InvalidInput;
    std::string token;               // access token (JWT): login, refresh, changePassword
    std::string refreshToken;        // login, refresh, changePassword
    std::int64_t userIdentifier = 0;
    Role role = Role::User;
};

struct PermissionCheckResult {
    AuthStatus status = AuthStatus::InvalidInput;
    bool isAllowed = false;
    std::int64_t userIdentifier = 0;
    Role role = Role::User;
};

struct UserListResult {
    AuthStatus status = AuthStatus::InvalidInput;
    std::vector<std::unique_ptr<User>> users;
};

// Registration, login, tokens, permissions and admin actions.
class AuthService {
public:
    AuthService(IUserRepository& userRepository,
                ISessionRepository& sessionRepository,
                const JwtManager& jwtManager,
                LoginLimiter& loginLimiter,
                std::chrono::seconds refreshTokenLifetime = std::chrono::hours(24 * 7));

    AuthResult registerUser(const std::string& email,
                            const std::string& password,
                            const std::string& firstName,
                            const std::string& lastName);

    // Gives an access token and a refresh token.
    AuthResult login(const std::string& email, const std::string& password);

    // POST /auth/refresh: the old refresh token is used once and replaced by a new one.
    AuthResult refresh(const std::string& refreshToken);

    // Signature, expiry, token version and blocking are all checked.
    AuthResult verifyToken(const std::string& token) const;

    // POST /auth/permissions. targetIdentifier is needed only for actions on a user.
    PermissionCheckResult checkPermission(const std::string& token,
                                          Permission permission,
                                          std::optional<std::int64_t> targetIdentifier) const;

    // Ends every session of the user: all access and refresh tokens become invalid.
    AuthStatus logout(const std::string& token);

    AuthResult changePassword(const std::string& token,
                              const std::string& oldPassword,
                              const std::string& newPassword);

    // POST /auth/revoke: own tokens, or (admin only) the tokens of another user.
    AuthStatus revokeTokens(const std::string& token, std::int64_t targetIdentifier);

    AuthStatus blockUser(const std::string& adminToken, std::int64_t targetIdentifier);
    AuthStatus unblockUser(const std::string& adminToken, std::int64_t targetIdentifier);
    AuthStatus revokeAccess(const std::string& adminToken, std::int64_t targetIdentifier);

    UserListResult listUsers(const std::string& adminToken) const;

    // GET /health
    bool isDatabaseAvailable() const;

private:
    AuthStatus runAdminAction(const std::string& adminToken,
                              std::int64_t targetIdentifier,
                              Permission permission);

    // Creates a session row and fills token and refreshToken. The mutex must be locked.
    void issueTokens(const User& user, AuthResult& result);

    IUserRepository& userRepository;
    ISessionRepository& sessionRepository;
    const JwtManager& jwtManager;
    LoginLimiter& loginLimiter;
    std::chrono::seconds refreshTokenLifetime;
    mutable std::mutex repositoryMutex;  // requests are handled in parallel threads
};
