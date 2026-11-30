#pragma once
#include <chrono>
#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>

#include "User.hpp"

// Brute force protection.
// Known users: the counter is stored in the user (database columns failed_login_attempts
// and locked_until), so it survives a restart and is shared by several service instances.
// Unknown emails: the counter is kept in memory, because there is no database row for them.
class LoginLimiter {
public:
    using Clock = std::chrono::steady_clock;

    explicit LoginLimiter(int maximumFailedAttempts = 6,
                          std::chrono::minutes attemptWindow = std::chrono::minutes(15),
                          std::chrono::minutes blockDuration = std::chrono::minutes(15));

    // Unknown emails (memory)
    bool isBlocked(const std::string& email) const;
    void registerFailedAttempt(const std::string& email);
    void registerSuccessfulLogin(const std::string& email);

    // Same as above with an explicit time, so the logic can be checked without waiting.
    bool isBlocked(const std::string& email, Clock::time_point now) const;
    void registerFailedAttempt(const std::string& email, Clock::time_point now);


    // Known users (stored in the User object, saved by the repository)
    bool isBlocked(const User& user, std::int64_t nowEpochSeconds) const;
    void registerFailedAttempt(User& user, std::int64_t nowEpochSeconds) const;
    void registerSuccessfulLogin(User& user) const;

    static std::int64_t currentEpochSeconds();

private:
    struct AttemptRecord {
        int failedAttempts = 0;
        Clock::time_point firstFailedAttemptTime;
        Clock::time_point blockedUntil;
    };

    int maximumFailedAttempts;
    std::chrono::minutes attemptWindow;
    std::chrono::minutes blockDuration;

    std::unordered_map<std::string, AttemptRecord> attemptRecords;
    mutable std::mutex attemptRecordsMutex;  // requests are handled in parallel threads
};
