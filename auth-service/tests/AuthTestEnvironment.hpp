#pragma once

#include <chrono>
#include <cstdint>
#include <string>

#include "AuthService.hpp"
#include "FakeSessionRepository.hpp"
#include "FakeUserRepository.hpp"
#include "JwtManager.hpp"
#include "LoginLimiter.hpp"
#include "PasswordHasher.hpp"

// AuthService with in-memory storage: one admin (identifier 1) and helpers.
// Login is limited to 3 failed attempts to keep the tests short.
struct AuthTestEnvironment {
    explicit AuthTestEnvironment(std::chrono::seconds refreshTokenLifetime = std::chrono::hours(1))
        : jwtManager("test-secret-key-with-at-least-32-characters"),
          loginLimiter(3, std::chrono::minutes(15), std::chrono::minutes(15)),
          authService(userRepository, sessionRepository, jwtManager, loginLimiter,
                      refreshTokenLifetime)
    {
        const Admin admin(0, adminEmail, PasswordHasher::hash(adminPassword), "Admin", "SecureCloud");
        adminIdentifier = userRepository.create(admin);
    }

    std::int64_t registerUser(const std::string& email)
    {
        return authService.registerUser(email, userPassword, "Dari", "Marchenko").userIdentifier;
    }

    AuthResult loginUser(const std::string& email)
    {
        return authService.login(email, userPassword);
    }

    AuthResult loginAdmin()
    {
        return authService.login(adminEmail, adminPassword);
    }

    const std::string adminEmail = "admin@test.com";
    const std::string adminPassword = "AdminPassword123";
    const std::string userPassword = "UserPassword123";

    FakeUserRepository userRepository;
    FakeSessionRepository sessionRepository;
    JwtManager jwtManager;
    LoginLimiter loginLimiter;
    AuthService authService;
    std::int64_t adminIdentifier = 0;
};
