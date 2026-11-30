#pragma once

#include <cstdint>
#include <optional>
#include <string>

// One row of the sessions table: one refresh token given at login.
struct Session {
    std::int64_t identifier = 0;
    std::int64_t userIdentifier = 0;
    std::string tokenHash;              // SHA-256 of the refresh token, never the token itself
    std::int64_t expiresAtEpochSeconds = 0;
    bool isRevoked = false;
};

class ISessionRepository {
public:
    virtual ~ISessionRepository() = default;

    // returns the identifier assigned by the storage
    virtual std::int64_t create(std::int64_t userIdentifier,
                                const std::string& tokenHash,
                                std::int64_t expiresAtEpochSeconds) = 0;

    virtual std::optional<Session> findByTokenHash(const std::string& tokenHash) const = 0;

    virtual void revoke(std::int64_t sessionIdentifier) = 0;
    virtual void revokeAllForUser(std::int64_t userIdentifier) = 0;
};
