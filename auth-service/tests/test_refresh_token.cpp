#include <gtest/gtest.h>

#include "RefreshTokenGenerator.hpp"

TEST(RefreshTokenGeneratorTest, TokenIs64HexadecimalCharacters)
{
    const std::string token = RefreshTokenGenerator::generate();
    EXPECT_EQ(token.size(), 64u);
    EXPECT_EQ(token.find_first_not_of("0123456789abcdef"), std::string::npos);
}

TEST(RefreshTokenGeneratorTest, TwoTokensAreDifferent)
{
    EXPECT_NE(RefreshTokenGenerator::generate(), RefreshTokenGenerator::generate());
}

TEST(RefreshTokenGeneratorTest, HashIsSha256AndNotTheToken)
{
    // SHA-256 of "abc", from the FIPS 180-2 standard
    EXPECT_EQ(RefreshTokenGenerator::hashForStorage("abc"),
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    const std::string token = RefreshTokenGenerator::generate();
    EXPECT_NE(RefreshTokenGenerator::hashForStorage(token), token);
}
