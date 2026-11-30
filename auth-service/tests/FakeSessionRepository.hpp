#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>

#include "ISessionRepository.hpp"

// In-memory sessions for tests, no database needed.
class FakeSessionRepository : public ISessionRepository {
public:
    std::int64_t create(std::int64_t userIdentifier,
                        const std::string& tokenHash,
                        std::int64_t expiresAtEpochSeconds) override
    {
        Session session;
        session.identifier = nextIdentifier;
        session.userIdentifier = userIdentifier;
        session.tokenHash = tokenHash;
        session.expiresAtEpochSeconds = expiresAtEpochSeconds;
        sessions.emplace(session.identifier, session);
        ++nextIdentifier;
        return session.identifier;
    }

    std::optional<Session> findByTokenHash(const std::string& tokenHash) const override
    {
        for (const auto& [identifier, session] : sessions) {
            if (session.tokenHash == tokenHash) {
                return session;
            }
        }
        return std::nullopt;
    }

    void revoke(std::int64_t sessionIdentifier) override
    {
        const auto found = sessions.find(sessionIdentifier);
        if (found != sessions.end()) {
            found->second.isRevoked = true;
        }
    }

    void revokeAllForUser(std::int64_t userIdentifier) override
    {
        for (auto& [identifier, session] : sessions) {
            if (session.userIdentifier == userIdentifier) {
                session.isRevoked = true;
            }
        }
    }

    int activeSessionCount(std::int64_t userIdentifier) const
    {
        int count = 0;
        for (const auto& [identifier, session] : sessions) {
            if (session.userIdentifier == userIdentifier && !session.isRevoked) {
                ++count;
            }
        }
        return count;
    }

private:
    std::map<std::int64_t, Session> sessions;
    std::int64_t nextIdentifier = 1;
};
