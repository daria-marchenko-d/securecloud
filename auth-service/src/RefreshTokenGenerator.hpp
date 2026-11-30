#pragma once

#include <string>

// Refresh tokens are random strings (not JWT). Only their hash is stored in the database.
class RefreshTokenGenerator {
public:
    // 32 random bytes written as 64 hexadecimal characters
    static std::string generate();

    // SHA-256 written as 64 hexadecimal characters
    static std::string hashForStorage(const std::string& refreshToken);
};
