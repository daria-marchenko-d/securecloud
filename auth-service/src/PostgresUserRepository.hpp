// #pragma once

// #include <cstdint>
// #include <memory>
// #include <string>
// #include <vector>

// #include <pqxx/pqxx>

// #include "IUserRepository.hpp"
// #include "User.hpp"

// // Users stored in PostgreSQL: tables users, roles and user_roles
// // (database/migrations/001_auth.sql and 002_auth_token_version.sql).
// // Not thread safe: AuthService locks a mutex around every call.
// class PostgresUserRepository : public IUserRepository {
// public:
//     // Example: "host=localhost port=5432 dbname=securecloud user=securecloud_app"
//     // The password is read from the PGPASSWORD environment variable.
//     explicit PostgresUserRepository(const std::string& connectionString);

//     std::unique_ptr<User> findByIdentifier(std::int64_t identifier) const override;
//     std::unique_ptr<User> findByEmail(const std::string& email) const override;
//     bool existsByEmail(const std::string& email) const override;
//     std::int64_t create(const User& user) override;
//     bool update(const User& user) override;
//     std::vector<std::unique_ptr<User>> findAll() const override;
//     bool checkConnection() const override;

// private:
//     std::unique_ptr<User> findOne(const std::string& condition, const std::string& value) const;

//     mutable PostgresConnection connection;  // reconnects once if PostgreSQL was restarted
// };
#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <vector>


#include <pqxx/pqxx>

#include "IUserRepository.hpp"
#include "PostgresConnection.hpp"
#include "User.hpp"

// Users stored in PostgreSQL: tables users, roles and user_roles
// (database/migrations/001_auth.sql and 002_auth_token_version.sql).
// Not thread safe: AuthService locks a mutex around every call.
class PostgresUserRepository : public IUserRepository {
public:
    // Example: "host=localhost port=5432 dbname=securecloud user=securecloud_app"
    // The password is read from the PGPASSWORD environment variable.
    explicit PostgresUserRepository(const std::string& connectionString);

    std::unique_ptr<User> findByIdentifier(std::int64_t identifier) const override;
    std::unique_ptr<User> findByEmail(const std::string& email) const override;
    bool existsByEmail(const std::string& email) const override;
    std::int64_t create(const User& user) override;
    bool update(const User& user) override;
    std::vector<std::unique_ptr<User>> findAll() const override;
    bool checkConnection() const override;

private:
    std::unique_ptr<User> findOne(const std::string& condition, const std::string& value) const;

    mutable PostgresConnection connection;  // reconnects once if PostgreSQL was restarted
};
