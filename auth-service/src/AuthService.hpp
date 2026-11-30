#pragma once

#include <cstdint>
#include <mutex>
#include <string>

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
    std::string token;               // filled by login and changePassword
    std::int64_t userIdentifier = 0;
    Role role = Role::User;
};

// Registration, login, logout, password change and admin actions.
class AuthService {
public:
    AuthService(IUserRepository& userRepository,
                const JwtManager& jwtManager,
                LoginLimiter& loginLimiter);

    AuthResult registerUser(const std::string& email,
                            const std::string& password,
                            const std::string& firstName,
                            const std::string& lastName);
    AuthResult login(const std::string& email, const std::string& password);

    // Signature, expiry, token version and blocking are all checked.
    AuthResult verifyToken(const std::string& token) const;

    // Ends every session of the user: all existing tokens become invalid.
    AuthStatus logout(const std::string& token);

    AuthResult changePassword(const std::string& token,
                              const std::string& oldPassword,
                              const std::string& newPassword);

    AuthStatus blockUser(const std::string& adminToken, std::int64_t targetIdentifier);
    AuthStatus unblockUser(const std::string& adminToken, std::int64_t targetIdentifier);
    AuthStatus revokeAccess(const std::string& adminToken, std::int64_t targetIdentifier);

private:
    AuthStatus runAdminAction(const std::string& adminToken,
                              std::int64_t targetIdentifier,
                              Permission permission);

    IUserRepository& userRepository;
    const JwtManager& jwtManager;
    LoginLimiter& loginLimiter;
    mutable std::mutex userRepositoryMutex;  // requests are handled in parallel threads
};
