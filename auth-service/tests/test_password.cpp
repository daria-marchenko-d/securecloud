#include <gtest/gtest.h>

#include "PasswordHasher.hpp"

TEST(PasswordHasherTest, HashIsArgon2idAndNotThePassword)
{
    const std::string hash = PasswordHasher::hash("CorrectPassword123");

    EXPECT_FALSE(hash.empty());
    EXPECT_NE(hash, "CorrectPassword123");
    EXPECT_EQ(hash.rfind("$argon2id$", 0), 0u);
}

TEST(PasswordHasherTest, CorrectPasswordIsAccepted)
{
    const std::string hash = PasswordHasher::hash("CorrectPassword123");

    EXPECT_TRUE(PasswordHasher::verify(hash, "CorrectPassword123"));
}

TEST(PasswordHasherTest, WrongPasswordIsRejected)
{
    const std::string hash = PasswordHasher::hash("CorrectPassword123");

    EXPECT_FALSE(PasswordHasher::verify(hash, "WrongPassword123"));
}

TEST(PasswordHasherTest, SamePasswordGivesDifferentHashes)
{
    EXPECT_NE(PasswordHasher::hash("CorrectPassword123"),
              PasswordHasher::hash("CorrectPassword123"));
}
