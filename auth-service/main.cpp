// #include <sodium.h>
// #include <pqxx/pqxx>

// #include <cstdlib>
// #include <iostream>
// #include <string>

// namespace {

// std::string envOr(const char* name, const std::string& fallback) {
//     const char* value = std::getenv(name);
//     return (value != nullptr && value[0] != '\0') ? std::string(value) : fallback;
// }

// }

// int main() {
//     std::cout << "[auth-service] starting\n";

//     // returns 0 = ok, 1 = already initialized, -1 = failure
//     if (sodium_init() < 0) {
//         std::cerr << "[auth-service] libsodium init failed\n";
//         return 1;
//     }
//     std::cout << "[auth-service] libsodium OK\n";

//     // the password is read from the PGPASSWORD environment variable
//     const std::string connectionString = envOr(
//         "AUTH_DB_CONNSTR",
//         "host=localhost port=5432 dbname=securecloud user=postgres");

//     try {
//         pqxx::connection connection(connectionString);
//         pqxx::nontransaction tx(connection);
//         const pqxx::result result = tx.exec("SELECT 1");
//         std::cout << "[auth-service] PostgreSQL OK (db: " << connection.dbname()
//                   << ", SELECT 1 = " << result[0][0].as<int>() << ")\n";
//     } catch (const std::exception& error) {
//         std::cerr << "[auth-service] PostgreSQL error: " << error.what() << "\n";
//         return 1;
//     }

//     std::cout << "[auth-service] ready\n";
//     return 0;
// }

#include <crow.h>
#include <sodium.h>

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <memory>
#include <string>

#include "AuthController.hpp"
#include "AuthService.hpp"
#include "JwtManager.hpp"
#include "LoginLimiter.hpp"
#include "PasswordHasher.hpp"
#include "User.hpp"
#include "PostgresSessionRepository.hpp"
#include "PostgresUserRepository.hpp"

namespace {

std::string environmentValueOr(const char* name, const std::string& fallback)
{
    const char* value = std::getenv(name);
    return (value != nullptr && value[0] != '\0') ? std::string(value) : fallback;
}

// Without a first admin nobody could block users, because /auth/register only creates users.
// Both names are accepted: AUTH_ADMIN_* and SECURECLOUD_ADMIN_* (team .env file).
void createFirstAdminIfConfigured(IUserRepository& userRepository)
{
    const std::string adminEmail = environmentValueOr("AUTH_ADMIN_EMAIL",
        environmentValueOr("SECURECLOUD_ADMIN_EMAIL", ""));
    const std::string adminPassword = environmentValueOr("AUTH_ADMIN_PASSWORD",
        environmentValueOr("SECURECLOUD_ADMIN_PASSWORD", ""));
    if (adminEmail.empty() || adminPassword.empty()) {
        std::cout << "[auth-service] AUTH_ADMIN_EMAIL / AUTH_ADMIN_PASSWORD not set: no admin created\n";
        return;
    }
    if (adminPassword.size() < User::minimumPasswordLength) {
        std::cerr << "[auth-service] AUTH_ADMIN_PASSWORD is shorter than "
                  << User::minimumPasswordLength << " characters: no admin created\n";
        return;
    }
    if (userRepository.existsByEmail(adminEmail)) {
        return;
    }
    const Admin firstAdmin(0, adminEmail, PasswordHasher::hash(adminPassword), "Admin", "SecureCloud");
    const std::int64_t adminIdentifier = userRepository.create(firstAdmin);
    std::cout << "[auth-service] admin created: " << adminEmail
              << " (userIdentifier " << adminIdentifier << ")" << std::endl;
}

}

int main()
{
    if (sodium_init() < 0) {
        std::cerr << "[auth-service] libsodium initialisation failed\n";
        return 1;
    }

    const std::string jwtSecretKey = environmentValueOr("AUTH_JWT_SECRET", "");
    if (jwtSecretKey.size() < JwtManager::minimumSecretKeyLength) {
        std::cerr << "[auth-service] AUTH_JWT_SECRET must contain at least "
                  << JwtManager::minimumSecretKeyLength << " characters\n";
        return 1;
    }

    const std::string certificatePath = environmentValueOr("AUTH_TLS_CERTIFICATE", "certs/server.crt");
    const std::string privateKeyPath = environmentValueOr("AUTH_TLS_PRIVATE_KEY", "certs/server.key");
    const int port = std::stoi(environmentValueOr("AUTH_PORT", "8443"));

    // The database password is read from PGPASSWORD
    const std::string connectionString = environmentValueOr("AUTH_DB_CONNSTR",
        "host=localhost port=5432 dbname=securecloud user=securecloud_app");
    std::unique_ptr<PostgresUserRepository> userRepository;
    std::unique_ptr<PostgresSessionRepository> sessionRepository;
    try {
        userRepository = std::make_unique<PostgresUserRepository>(connectionString);
        sessionRepository = std::make_unique<PostgresSessionRepository>(connectionString);
        createFirstAdminIfConfigured(*userRepository);
    } catch (const std::exception& error) {
        std::cerr << "[auth-service] PostgreSQL error: " << error.what() << "\n";
        return 1;
    }
    std::cout << "[auth-service] PostgreSQL connected" << std::endl;

    const JwtManager jwtManager(jwtSecretKey, std::chrono::hours(1));
    LoginLimiter loginLimiter(6, std::chrono::minutes(15), std::chrono::minutes(15));
    AuthService authService(*userRepository, *sessionRepository, jwtManager, loginLimiter,
                            std::chrono::hours(24 * 7));
    AuthController authController(authService);

    crow::SimpleApp application;
    application.loglevel(crow::LogLevel::Warning);

    try {
        application.ssl_file(certificatePath, privateKeyPath);
    } catch (const std::exception& error) {
        std::cerr << "[auth-service] TLS certificate or private key not loaded: "
                  << certificatePath << " / " << privateKeyPath << " (" << error.what() << ")\n";
        return 1;
    }

    authController.registerRoutes(application);

    std::cout << "[auth-service] listening on https://localhost:" << port << std::endl;
    try {
        application.bindaddr("0.0.0.0").port(static_cast<std::uint16_t>(port)).multithreaded().run();
    } catch (const std::exception& error) {
        std::cerr << "[auth-service] cannot listen on port " << port << " (" << error.what() << ")\n";
        return 1;
    }
    return 0;
}
