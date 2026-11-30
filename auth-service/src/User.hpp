// #pragma once

// #include <cstddef>
// #include <cstdint>
// #include <string>

// #include "Role.hpp"

// enum class UserStatus {
//     Online,
//     Away,
//     Busy,
//     Offline
// };

// enum class StatusVisibility {
//     Everyone,
//     Contacts,
//     Nobody
// };

// std::string userStatusToString(UserStatus status);
// UserStatus userStatusFromString(const std::string& text);
// std::string statusVisibilityToString(StatusVisibility visibility);
// StatusVisibility statusVisibilityFromString(const std::string& text);

// class User {
// public:
//     User(std::int64_t identifier,
//          std::string email,
//          std::string passwordHash,
//          Role role,
//          std::string name,
//          UserStatus status = UserStatus::Offline,
//          StatusVisibility statusVisibility = StatusVisibility::Contacts,
//          bool isBlocked = false,
//          int tokenVersion = 1);

//     virtual ~User() = default;

//     bool verifyPassword(const std::string& password) const;
//     bool changePassword(const std::string& oldPassword, const std::string& newPassword);
//     void updateStatus(UserStatus newStatus);
//     void incrementTokenVersion();

//     std::int64_t getIdentifier() const { return identifier; }
//     const std::string& getEmail() const { return email; }
//     const std::string& getPasswordHash() const { return passwordHash; }
//     Role getRole() const { return role; }
//     const std::string& getName() const { return name; }
//     UserStatus getStatus() const { return status; }
//     StatusVisibility getStatusVisibility() const { return statusVisibility; }
//     bool getIsBlocked() const { return isBlocked; }
//     int getTokenVersion() const { return tokenVersion; }

//     // No setter for passwordHash or role: use changePassword / the Admin class.
//     void setIdentifier(std::int64_t newIdentifier) { identifier = newIdentifier; }
//     void setStatusVisibility(StatusVisibility newVisibility) { statusVisibility = newVisibility; }
//     void setIsBlocked(bool newIsBlocked) { isBlocked = newIsBlocked; }

//     static constexpr std::size_t minimumPasswordLength = 12;

// private:
//     std::int64_t identifier = 0;  // 0 = not saved in the database yet
//     std::string email;
//     std::string passwordHash;     // Argon2id hash, never the plain password
//     Role role = Role::User;
//     std::string name;
//     UserStatus status = UserStatus::Offline;
//     StatusVisibility statusVisibility = StatusVisibility::Contacts;
//     bool isBlocked = false;
//     int tokenVersion = 1;         // tokens with an older version are rejected
// };

// class Admin : public User {
// public:
//     Admin(std::int64_t identifier,
//           std::string email,
//           std::string passwordHash,
//           std::string name,
//           UserStatus status = UserStatus::Offline,
//           StatusVisibility statusVisibility = StatusVisibility::Contacts,
//           bool isBlocked = false,
//           int tokenVersion = 1);

//     void blockUser(User& targetUser) const;
//     void unblockUser(User& targetUser) const;
//     void revokeAccess(User& targetUser) const;
// };

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

#include "Role.hpp"

enum class UserStatus {
    Online,
    Away,
    Busy,
    Offline
};

enum class StatusVisibility {
    Everyone,
    Contacts,
    Nobody
};

std::string userStatusToString(UserStatus status);
UserStatus userStatusFromString(const std::string& text);
std::string statusVisibilityToString(StatusVisibility visibility);
StatusVisibility statusVisibilityFromString(const std::string& text);

class User {
public:
    User(std::int64_t identifier,
         std::string email,
         std::string passwordHash,
         Role role,
         std::string firstName,
         std::string lastName,
         UserStatus status = UserStatus::Offline,
         StatusVisibility statusVisibility = StatusVisibility::Contacts,
         bool isBlocked = false,
         int tokenVersion = 1);

    virtual ~User() = default;

    bool verifyPassword(const std::string& password) const;
    bool changePassword(const std::string& oldPassword, const std::string& newPassword);
    void updateStatus(UserStatus newStatus);
    void incrementTokenVersion();

    std::int64_t getIdentifier() const { return identifier; }
    const std::string& getEmail() const { return email; }
    const std::string& getPasswordHash() const { return passwordHash; }
    Role getRole() const { return role; }
    const std::string& getFirstName() const { return firstName; }
    const std::string& getLastName() const { return lastName; }
    UserStatus getStatus() const { return status; }
    StatusVisibility getStatusVisibility() const { return statusVisibility; }
    bool getIsBlocked() const { return isBlocked; }
    int getTokenVersion() const { return tokenVersion; }
    int getFailedLoginAttempts() const { return failedLoginAttempts; }
    std::int64_t getLockedUntilEpochSeconds() const { return lockedUntilEpochSeconds; }

    // No setter for passwordHash or role: use changePassword / the Admin class.
    void setIdentifier(std::int64_t newIdentifier) { identifier = newIdentifier; }
    void setStatusVisibility(StatusVisibility newVisibility) { statusVisibility = newVisibility; }
    void setIsBlocked(bool newIsBlocked) { isBlocked = newIsBlocked; }
        // Login lock (columns failed_login_attempts and locked_until), managed by LoginLimiter.
    void setFailedLoginAttempts(int newFailedLoginAttempts) { failedLoginAttempts = newFailedLoginAttempts; }
    void setLockedUntilEpochSeconds(std::int64_t newLockedUntil) { lockedUntilEpochSeconds = newLockedUntil; }

    static constexpr std::size_t minimumPasswordLength = 12;

private:
    std::int64_t identifier = 0;  // 0 = not saved in the database yet
    std::string email;
    std::string passwordHash;     // Argon2id hash, never the plain password
    Role role = Role::User;
    std::string firstName;
    std::string lastName;
    UserStatus status = UserStatus::Offline;
    StatusVisibility statusVisibility = StatusVisibility::Contacts;
    bool isBlocked = false;
    int tokenVersion = 1;         // tokens with an older version are rejected
    int failedLoginAttempts = 0;
    std::int64_t lockedUntilEpochSeconds = 0;  // seconds since 1970-01-01 UTC, 0 = not locked
};

class Admin : public User {
public:
    Admin(std::int64_t identifier,
          std::string email,
          std::string passwordHash,
          std::string firstName,
          std::string lastName,
          UserStatus status = UserStatus::Offline,
          StatusVisibility statusVisibility = StatusVisibility::Contacts,
          bool isBlocked = false,
          int tokenVersion = 1);

    void blockUser(User& targetUser) const;
    void unblockUser(User& targetUser) const;
    void revokeAccess(User& targetUser) const;
};
