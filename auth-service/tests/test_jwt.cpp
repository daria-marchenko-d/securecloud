#include <gtest/gtest.h>

#include <chrono>
#include <stdexcept>

#include "JwtManager.hpp"
#include "User.hpp"

namespace {

const std::string secretKey = "test-secret-key-with-at-least-32-characters";

User sampleUser()
{
    return User(5, "dari@test.com", "hash", Role::User, "Dari", "Marchenko",
                UserStatus::Offline, StatusVisibility::Contacts, false, 3);
}

}

TEST(JwtManagerTest, ShortSecretKeyIsRejected)
{
    EXPECT_THROW(JwtManager("short"), std::invalid_argument);
}

TEST(JwtManagerTest, CreatedTokenIsVerifiedWithItsClaims)
{
    const JwtManager jwtManager(secretKey);
    const std::string token = jwtManager.createToken(sampleUser());

    const auto claims = jwtManager.verifyToken(token);
    ASSERT_TRUE(claims.has_value());
    EXPECT_EQ(claims->userIdentifier, 5);
    EXPECT_EQ(claims->role, Role::User);
    EXPECT_EQ(claims->tokenVersion, 3);
}

TEST(JwtManagerTest, AdminRoleIsWrittenInToken)
{
    const JwtManager jwtManager(secretKey);
    const Admin admin(1, "admin@test.com", "hash", "Admin", "SecureCloud");

    const auto claims = jwtManager.verifyToken(jwtManager.createToken(admin));
    ASSERT_TRUE(claims.has_value());
    EXPECT_EQ(claims->role, Role::Admin);
}

TEST(JwtManagerTest, TokenSignedWithAnotherKeyIsRejected)
{
    const JwtManager jwtManager(secretKey);
    const JwtManager otherManager("another-secret-key-with-at-least-32-chars");

    EXPECT_FALSE(jwtManager.verifyToken(otherManager.createToken(sampleUser())).has_value());
}

TEST(JwtManagerTest, ModifiedTokenIsRejected)
{
    const JwtManager jwtManager(secretKey);
    std::string token = jwtManager.createToken(sampleUser());
    const std::size_t payloadPosition = token.find('.') + 1;
    token[payloadPosition] = token[payloadPosition] == 'A' ? 'B' : 'A';

    EXPECT_FALSE(jwtManager.verifyToken(token).has_value());
}

TEST(JwtManagerTest, ExpiredTokenIsRejected)
{
    const JwtManager jwtManager(secretKey, std::chrono::seconds(-120));
    EXPECT_FALSE(jwtManager.verifyToken(jwtManager.createToken(sampleUser())).has_value());
}

TEST(JwtManagerTest, GarbageIsRejected)
{
    const JwtManager jwtManager(secretKey);
    EXPECT_FALSE(jwtManager.verifyToken("").has_value());
    EXPECT_FALSE(jwtManager.verifyToken("not.a.token").has_value());
}
