#include "RefreshTokenGenerator.hpp"

#include <sodium.h>

#include <stdexcept>

namespace {

void ensureSodiumReady()
{
    if (sodium_init() < 0) {
        throw std::runtime_error("libsodium init failed"); // GCOVR_EXCL_LINE system failure
    }
}

std::string toHexadecimal(const unsigned char* bytes, std::size_t length)
{
    std::string hexadecimal(length * 2 + 1, '\0');
    sodium_bin2hex(hexadecimal.data(), hexadecimal.size(), bytes, length);
    hexadecimal.pop_back();  // remove the final '\0'
    return hexadecimal;
}

}

std::string RefreshTokenGenerator::generate()
{
    ensureSodiumReady();

    unsigned char randomBytes[32];
    randombytes_buf(randomBytes, sizeof randomBytes);
    return toHexadecimal(randomBytes, sizeof randomBytes);
}

std::string RefreshTokenGenerator::hashForStorage(const std::string& refreshToken)
{
    ensureSodiumReady();

    unsigned char digest[crypto_hash_sha256_BYTES];
    crypto_hash_sha256(digest,
                       reinterpret_cast<const unsigned char*>(refreshToken.data()),
                       refreshToken.size());
    return toHexadecimal(digest, sizeof digest);
}
