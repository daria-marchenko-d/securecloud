#include "PostgresSessionRepository.hpp"

#include "PostgresQuery.hpp"

PostgresSessionRepository::PostgresSessionRepository(const std::string& connectionString)
    : connection(connectionString)
{
}

std::int64_t PostgresSessionRepository::create(std::int64_t userIdentifier,
                                               const std::string& tokenHash,
                                               std::int64_t expiresAtEpochSeconds)
{
    const auto operation = [&](pqxx::work& transaction) {
        return executeQuery(transaction,
            "INSERT INTO sessions (user_id, token_hash, expires_at) "
            "VALUES ($1, $2, to_timestamp($3)) RETURNING id",
            userIdentifier, tokenHash, expiresAtEpochSeconds);
    };
    const pqxx::result inserted = connection.run(operation);
    return inserted[0][0].as<std::int64_t>();
}

std::optional<Session> PostgresSessionRepository::findByTokenHash(const std::string& tokenHash) const
{
    const auto operation = [&](pqxx::work& transaction) {
        return executeQuery(transaction,
            "SELECT id, user_id, token_hash, "
            "       EXTRACT(EPOCH FROM expires_at)::BIGINT AS expires_at_epoch, "
            "       revoked_at IS NOT NULL AS is_revoked "
            "FROM sessions WHERE token_hash = $1",
            tokenHash);
    };
    const pqxx::result result = connection.run(operation);

    if (result.empty()) {
        return std::nullopt;
    }
    const pqxx::row row = result[0];
    Session session;
    session.identifier = row["id"].as<std::int64_t>();
    session.userIdentifier = row["user_id"].as<std::int64_t>();
    session.tokenHash = row["token_hash"].as<std::string>();
    session.expiresAtEpochSeconds = row["expires_at_epoch"].as<std::int64_t>();
    session.isRevoked = row["is_revoked"].as<bool>();
    return session;
}

void PostgresSessionRepository::revoke(std::int64_t sessionIdentifier)
{
    const auto operation = [&](pqxx::work& transaction) {
        return executeQuery(transaction,
            "UPDATE sessions SET revoked_at = CURRENT_TIMESTAMP "
            "WHERE id = $1 AND revoked_at IS NULL",
            sessionIdentifier);
    };
    connection.run(operation);
}

void PostgresSessionRepository::revokeAllForUser(std::int64_t userIdentifier)
{
    const auto operation = [&](pqxx::work& transaction) {
        return executeQuery(transaction,
            "UPDATE sessions SET revoked_at = CURRENT_TIMESTAMP "
            "WHERE user_id = $1 AND revoked_at IS NULL",
            userIdentifier);
    };
    connection.run(operation);
}
