#include <gtest/gtest.h>

#include <cstdlib>
#include <memory>
#include <string>

#include <pqxx/pqxx>

#include "LoginLimiter.hpp"
#include "PostgresSessionRepository.hpp"
#include "PostgresUserRepository.hpp"
#include "RefreshTokenGenerator.hpp"
#include "User.hpp"

// Integration tests with a real PostgreSQL database.
// They run only if AUTH_TEST_DB_CONNSTR is set, for example:
//   AUTH_TEST_DB_CONNSTR="host=localhost dbname=securecloud_test user=securecloud_app"
// WARNING: the tables users, user_roles and sessions of that database are emptied.

namespace {

class PostgresRepositoryTest : public ::testing::Test {
protected:
    void SetUp() override
    {
        const char* value = std::getenv("AUTH_TEST_DB_CONNSTR");
        if (value == nullptr || value[0] == '\0') {
            GTEST_SKIP() << "AUTH_TEST_DB_CONNSTR not set: PostgreSQL tests skipped";
        }
        connectionString = value;

        pqxx::connection connection(connectionString);
        pqxx::work transaction(connection);
        transaction.exec("TRUNCATE sessions, user_roles, users RESTART IDENTITY CASCADE");
        transaction.commit();

        userRepository = std::make_unique<PostgresUserRepository>(connectionString);
        sessionRepository = std::make_unique<PostgresSessionRepository>(connectionString);
    }

    std::string connectionString;
    std::unique_ptr<PostgresUserRepository> userRepository;
    std::unique_ptr<PostgresSessionRepository> sessionRepository;
};

}

TEST_F(PostgresRepositoryTest, CreateAndFindUserWithTerrainRole)
{
    const User user(0, "dari@test.com", "hash", Role::User, "Dari", "Marchenko");
    const std::int64_t identifier = userRepository->create(user);

    const auto found = userRepository->findByIdentifier(identifier);
    ASSERT_NE(found, nullptr);
    EXPECT_EQ(found->getEmail(), "dari@test.com");
    EXPECT_EQ(found->getFirstName(), "Dari");
    EXPECT_EQ(found->getRole(), Role::User);
    EXPECT_EQ(found->getTokenVersion(), 1);
    EXPECT_TRUE(userRepository->existsByEmail("dari@test.com"));
    EXPECT_FALSE(userRepository->existsByEmail("nobody@test.com"));
    EXPECT_EQ(userRepository->findByEmail("nobody@test.com"), nullptr);
}

TEST_F(PostgresRepositoryTest, AdminRowIsReadAsAdmin)
{
    const Admin admin(0, "admin@test.com", "hash", "Admin", "SecureCloud");
    userRepository->create(admin);

    const auto found = userRepository->findByEmail("admin@test.com");
    ASSERT_NE(found, nullptr);
    EXPECT_NE(dynamic_cast<const Admin*>(found.get()), nullptr);
}

TEST_F(PostgresRepositoryTest, UpdateSavesBlockVersionAndLoginLock)
{
    const std::int64_t identifier =
        userRepository->create(User(0, "dari@test.com", "hash", Role::User, "Dari", "Marchenko"));
    auto user = userRepository->findByIdentifier(identifier);
    user->setIsBlocked(true);
    user->incrementTokenVersion();
    user->setFailedLoginAttempts(4);
    user->setLockedUntilEpochSeconds(LoginLimiter::currentEpochSeconds() + 900);
    EXPECT_TRUE(userRepository->update(*user));

    // a new repository = a restarted service
    PostgresUserRepository restartedRepository(connectionString);
    const auto reloaded = restartedRepository.findByIdentifier(identifier);
    EXPECT_TRUE(reloaded->getIsBlocked());
    EXPECT_EQ(reloaded->getTokenVersion(), 2);
    EXPECT_EQ(reloaded->getFailedLoginAttempts(), 4);
    EXPECT_EQ(reloaded->getLockedUntilEpochSeconds(), user->getLockedUntilEpochSeconds());

    reloaded->setLockedUntilEpochSeconds(0);
    restartedRepository.update(*reloaded);
    EXPECT_EQ(userRepository->findByIdentifier(identifier)->getLockedUntilEpochSeconds(), 0);
}

TEST_F(PostgresRepositoryTest, UpdateOfUnknownUserReturnsFalse)
{
    const User ghost(999, "ghost@test.com", "hash", Role::User, "G", "H");
    EXPECT_FALSE(userRepository->update(ghost));
}

TEST_F(PostgresRepositoryTest, FindAllAndCheckConnection)
{
    userRepository->create(User(0, "a@test.com", "hash", Role::User, "A", "A"));
    userRepository->create(User(0, "b@test.com", "hash", Role::User, "B", "B"));

    const auto users = userRepository->findAll();
    ASSERT_EQ(users.size(), 2u);
    EXPECT_EQ(users[0]->getEmail(), "a@test.com");
    EXPECT_TRUE(userRepository->checkConnection());
}

TEST_F(PostgresRepositoryTest, SessionsAreCreatedFoundAndRevoked)
{
    const std::int64_t userIdentifier =
        userRepository->create(User(0, "dari@test.com", "hash", Role::User, "Dari", "Marchenko"));
    const std::string firstHash = RefreshTokenGenerator::hashForStorage("first");
    const std::string secondHash = RefreshTokenGenerator::hashForStorage("second");
    const std::int64_t expiresAt = LoginLimiter::currentEpochSeconds() + 3600;

    const std::int64_t firstSession = sessionRepository->create(userIdentifier, firstHash, expiresAt);
    sessionRepository->create(userIdentifier, secondHash, expiresAt);

    auto found = sessionRepository->findByTokenHash(firstHash);
    ASSERT_TRUE(found.has_value());
    EXPECT_EQ(found->userIdentifier, userIdentifier);
    EXPECT_EQ(found->expiresAtEpochSeconds, expiresAt);
    EXPECT_FALSE(found->isRevoked);
    EXPECT_FALSE(sessionRepository->findByTokenHash("unknown").has_value());

    sessionRepository->revoke(firstSession);
    EXPECT_TRUE(sessionRepository->findByTokenHash(firstHash)->isRevoked);
    EXPECT_FALSE(sessionRepository->findByTokenHash(secondHash)->isRevoked);

    sessionRepository->revokeAllForUser(userIdentifier);
    EXPECT_TRUE(sessionRepository->findByTokenHash(secondHash)->isRevoked);
}

TEST_F(PostgresRepositoryTest, ReconnectsAfterServerClosedTheConnection)
{
    const User user(0, "dari@test.com", "hash", Role::User, "Dari", "Marchenko");
    const std::int64_t identifier = userRepository->create(user);

    // Same effect as a PostgreSQL restart: the server closes the open connections of the repositories
    pqxx::connection otherConnection(connectionString);
    pqxx::work transaction(otherConnection);
    transaction.exec("SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                     "WHERE datname = current_database() AND pid <> pg_backend_pid()");
    transaction.commit();

    EXPECT_TRUE(userRepository->checkConnection());
    EXPECT_NE(userRepository->findByIdentifier(identifier), nullptr);
    EXPECT_GT(sessionRepository->create(identifier, "hash-after-restart", 4102444800), 0);
}
