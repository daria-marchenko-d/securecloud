#include "LoginLimiter.hpp"

LoginLimiter::LoginLimiter(int maximumFailedAttempts,
                           std::chrono::minutes attemptWindow,
                           std::chrono::minutes blockDuration)
    : maximumFailedAttempts(maximumFailedAttempts),
      attemptWindow(attemptWindow),
      blockDuration(blockDuration)
{
}

bool LoginLimiter::isBlocked(const std::string& email) const
{
    return isBlocked(email, Clock::now());
}

void LoginLimiter::registerFailedAttempt(const std::string& email)
{
    registerFailedAttempt(email, Clock::now());
}

bool LoginLimiter::isBlocked(const std::string& email, Clock::time_point now) const
{
    const std::lock_guard<std::mutex> lock(attemptRecordsMutex);

    const auto found = attemptRecords.find(email);
    if (found == attemptRecords.end()) {
        return false;
    }
    return now < found->second.blockedUntil;
}

void LoginLimiter::registerFailedAttempt(const std::string& email, Clock::time_point now)
{
    const std::lock_guard<std::mutex> lock(attemptRecordsMutex);

    AttemptRecord& record = attemptRecords[email];

    const bool windowExpired = now - record.firstFailedAttemptTime > attemptWindow;
    if (record.failedAttempts == 0 || windowExpired) {
        record.failedAttempts = 0;
        record.firstFailedAttemptTime = now;
    }

    ++record.failedAttempts;

    if (record.failedAttempts >= maximumFailedAttempts) {
        record.blockedUntil = now + blockDuration;
        record.failedAttempts = 0;
    }
}

void LoginLimiter::registerSuccessfulLogin(const std::string& email)
{
    const std::lock_guard<std::mutex> lock(attemptRecordsMutex);
    attemptRecords.erase(email);
}


bool LoginLimiter::isBlocked(const User& user, std::int64_t nowEpochSeconds) const
{
    return nowEpochSeconds < user.getLockedUntilEpochSeconds();
}

// The database has no "first failed attempt" column, so the counter counts failures
// since the last successful login; it restarts after each lock.
void LoginLimiter::registerFailedAttempt(User& user, std::int64_t nowEpochSeconds) const
{
    const int failedAttempts = user.getFailedLoginAttempts() + 1;
    if (failedAttempts >= maximumFailedAttempts) {
        const auto blockSeconds = std::chrono::duration_cast<std::chrono::seconds>(blockDuration);
        user.setLockedUntilEpochSeconds(nowEpochSeconds + blockSeconds.count());
        user.setFailedLoginAttempts(0);
        return;
    }
    user.setFailedLoginAttempts(failedAttempts);
}

void LoginLimiter::registerSuccessfulLogin(User& user) const
{
    user.setFailedLoginAttempts(0);
    user.setLockedUntilEpochSeconds(0);
}

std::int64_t LoginLimiter::currentEpochSeconds()
{
    const auto sinceEpoch = std::chrono::system_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::seconds>(sinceEpoch).count();
}
