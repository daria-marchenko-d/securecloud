#include <gtest/gtest.h>

#include <chrono>

#include "LoginLimiter.hpp"
#include "User.hpp"

namespace {

User sampleUser()
{
    return User(1, "dari@test.com", "hash", Role::User, "Dari", "Marchenko");
}

}

TEST(LoginLimiterMemoryTest, BlocksAfterMaximumFailedAttempts)
{
    LoginLimiter limiter(3, std::chrono::minutes(15), std::chrono::minutes(15));
    const auto start = LoginLimiter::Clock::now();

    limiter.registerFailedAttempt("x@test.com", start);
    limiter.registerFailedAttempt("x@test.com", start);
    EXPECT_FALSE(limiter.isBlocked("x@test.com", start));

    limiter.registerFailedAttempt("x@test.com", start);
    EXPECT_TRUE(limiter.isBlocked("x@test.com", start));
    EXPECT_FALSE(limiter.isBlocked("other@test.com", start));
}

TEST(LoginLimiterMemoryTest, BlockEndsAfterBlockDuration)
{
    LoginLimiter limiter(1, std::chrono::minutes(15), std::chrono::minutes(15));
    const auto start = LoginLimiter::Clock::now();

    limiter.registerFailedAttempt("x@test.com", start);
    EXPECT_TRUE(limiter.isBlocked("x@test.com", start + std::chrono::minutes(14)));
    EXPECT_FALSE(limiter.isBlocked("x@test.com", start + std::chrono::minutes(16)));
}

TEST(LoginLimiterMemoryTest, OldAttemptsOutsideWindowAreForgotten)
{
    LoginLimiter limiter(2, std::chrono::minutes(15), std::chrono::minutes(15));
    const auto start = LoginLimiter::Clock::now();

    limiter.registerFailedAttempt("x@test.com", start);
    limiter.registerFailedAttempt("x@test.com", start + std::chrono::minutes(20));
    EXPECT_FALSE(limiter.isBlocked("x@test.com", start + std::chrono::minutes(20)));
}

TEST(LoginLimiterMemoryTest, SuccessfulLoginClearsCounter)
{
    LoginLimiter limiter(2, std::chrono::minutes(15), std::chrono::minutes(15));
    const auto start = LoginLimiter::Clock::now();

    limiter.registerFailedAttempt("x@test.com", start);
    limiter.registerSuccessfulLogin("x@test.com");
    limiter.registerFailedAttempt("x@test.com", start);
    EXPECT_FALSE(limiter.isBlocked("x@test.com", start));
}

TEST(LoginLimiterMemoryTest, DefaultClockOverloadsWork)
{
    LoginLimiter limiter(1, std::chrono::minutes(15), std::chrono::minutes(15));
    EXPECT_FALSE(limiter.isBlocked("x@test.com"));
    limiter.registerFailedAttempt("x@test.com");
    EXPECT_TRUE(limiter.isBlocked("x@test.com"));
}

TEST(LoginLimiterUserTest, LockIsStoredInUser)
{
    LoginLimiter limiter(3, std::chrono::minutes(15), std::chrono::minutes(15));
    User user = sampleUser();
    const std::int64_t now = 1'000'000;

    limiter.registerFailedAttempt(user, now);
    limiter.registerFailedAttempt(user, now);
    EXPECT_EQ(user.getFailedLoginAttempts(), 2);
    EXPECT_FALSE(limiter.isBlocked(user, now));

    limiter.registerFailedAttempt(user, now);
    EXPECT_EQ(user.getFailedLoginAttempts(), 0);
    EXPECT_EQ(user.getLockedUntilEpochSeconds(), now + 15 * 60);
    EXPECT_TRUE(limiter.isBlocked(user, now + 60));
    EXPECT_FALSE(limiter.isBlocked(user, now + 15 * 60));
}

TEST(LoginLimiterUserTest, SuccessfulLoginClearsUserLock)
{
    LoginLimiter limiter(2, std::chrono::minutes(15), std::chrono::minutes(15));
    User user = sampleUser();

    limiter.registerFailedAttempt(user, 100);
    limiter.registerSuccessfulLogin(user);
    EXPECT_EQ(user.getFailedLoginAttempts(), 0);
    EXPECT_EQ(user.getLockedUntilEpochSeconds(), 0);
}

TEST(LoginLimiterUserTest, CurrentEpochSecondsIsAfter2025)
{
    EXPECT_GT(LoginLimiter::currentEpochSeconds(), 1'735'689'600);  // 2025-01-01
}
