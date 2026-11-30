#pragma once

#include <cstdint>
#include <optional>
#include <string>

#include <pqxx/pqxx>

#include "ISessionRepository.hpp"
#include "PostgresConnection.hpp"

// Refresh token sessions stored in the sessions table (database/migrations/001_auth.sql).
// Not thread safe: AuthService locks a mutex around every call.
class PostgresSessionRepository : public ISessionRepository {
public:
    explicit PostgresSessionRepository(const std::string& connectionString);

    std::int64_t create(std::int64_t userIdentifier,
                        const std::string& tokenHash,
                        std::int64_t expiresAtEpochSeconds) override;
    std::optional<Session> findByTokenHash(const std::string& tokenHash) const override;
    void revoke(std::int64_t sessionIdentifier) override;
    void revokeAllForUser(std::int64_t userIdentifier) override;

private:
    mutable PostgresConnection connection;  // reconnects once if PostgreSQL was restarted
};
