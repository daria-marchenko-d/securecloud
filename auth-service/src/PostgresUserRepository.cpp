#include "PostgresUserRepository.hpp"

#include <stdexcept>

#include "PostgresQuery.hpp"

namespace {

// Role names from database/seeds/001_roles.sql
const char* const adminRoleName = "admin";
const char* const defaultRoleName = "terrain";

const char* const selectUserColumns =
    "SELECT u.id, u.email, u.password_hash, u.first_name, u.last_name, "
    "       u.is_active, u.token_version, u.failed_login_attempts, "
    "       COALESCE(EXTRACT(EPOCH FROM u.locked_until)::BIGINT, 0) AS locked_until_epoch, "
    "       EXISTS (SELECT 1 FROM user_roles ur JOIN roles r ON r.id = ur.role_id "
    "               WHERE ur.user_id = u.id AND r.name = 'admin') AS is_admin "
    "FROM users u ";

std::unique_ptr<User> userFromRow(const pqxx::row& row)
{
    const auto identifier = row["id"].as<std::int64_t>();
    auto email = row["email"].as<std::string>();
    auto passwordHash = row["password_hash"].as<std::string>();
    auto firstName = row["first_name"].as<std::string>();
    auto lastName = row["last_name"].as<std::string>();
    const bool isBlocked = !row["is_active"].as<bool>();
    const int tokenVersion = row["token_version"].as<int>();

    std::unique_ptr<User> user;
    if (row["is_admin"].as<bool>()) {
        user = std::make_unique<Admin>(identifier, std::move(email), std::move(passwordHash),
                                       std::move(firstName), std::move(lastName),
                                       UserStatus::Offline, StatusVisibility::Contacts,
                                       isBlocked, tokenVersion);
    } else {
        user = std::make_unique<User>(identifier, std::move(email), std::move(passwordHash),
                                      Role::User, std::move(firstName), std::move(lastName),
                                      UserStatus::Offline, StatusVisibility::Contacts,
                                      isBlocked, tokenVersion);
    }
    user->setFailedLoginAttempts(row["failed_login_attempts"].as<int>());
    user->setLockedUntilEpochSeconds(row["locked_until_epoch"].as<std::int64_t>());
    return user;
}

}

PostgresUserRepository::PostgresUserRepository(const std::string& connectionString)
    : connection(connectionString)
{
}

std::unique_ptr<User> PostgresUserRepository::findByIdentifier(std::int64_t identifier) const
{
    return findOne("WHERE u.id = $1", std::to_string(identifier));
}

std::unique_ptr<User> PostgresUserRepository::findByEmail(const std::string& email) const
{
    return findOne("WHERE u.email = $1", email);
}

bool PostgresUserRepository::existsByEmail(const std::string& email) const
{
    const auto operation = [&](pqxx::work& transaction) {
        return executeQuery(transaction, "SELECT EXISTS (SELECT 1 FROM users WHERE email = $1)", email);
    };
    const pqxx::result result = connection.run(operation);
    return result[0][0].as<bool>();
}

std::int64_t PostgresUserRepository::create(const User& user)
{
    const auto operation = [&](pqxx::work& transaction) {
        pqxx::result insertedRow = executeQuery(transaction,
            "INSERT INTO users (email, password_hash, first_name, last_name, is_active, token_version) "
            "VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
            user.getEmail(), user.getPasswordHash(), user.getFirstName(), user.getLastName(),
            !user.getIsBlocked(), user.getTokenVersion());
        const auto newIdentifier = insertedRow[0][0].as<std::int64_t>();

        const std::string roleName = user.getRole() == Role::Admin ? adminRoleName : defaultRoleName;
        const pqxx::result roleLink = executeQuery(transaction,
            "INSERT INTO user_roles (user_id, role_id) SELECT $1, id FROM roles WHERE name = $2",
            newIdentifier, roleName);
        if (roleLink.affected_rows() != 1) {
            throw std::runtime_error("Role '" + roleName // GCOVR_EXCL_LINE roles seed not run
                                     + "' not found: run database/seeds/001_roles.sql"); // GCOVR_EXCL_LINE
        }

        return insertedRow;  // nothing is saved if anything above failed
    };
    const pqxx::result inserted = connection.run(operation);
    return inserted[0][0].as<std::int64_t>();
}

bool PostgresUserRepository::update(const User& user)
{
    const auto operation = [&](pqxx::work& transaction) {
        return executeQuery(transaction,
            "UPDATE users SET email = $2, password_hash = $3, first_name = $4, last_name = $5, "
            "is_active = $6, token_version = $7, failed_login_attempts = $8, "
            "locked_until = to_timestamp(NULLIF($9::BIGINT, 0)), updated_at = CURRENT_TIMESTAMP "
            "WHERE id = $1",
            user.getIdentifier(), user.getEmail(), user.getPasswordHash(),
            user.getFirstName(), user.getLastName(), !user.getIsBlocked(), user.getTokenVersion(),
            user.getFailedLoginAttempts(), user.getLockedUntilEpochSeconds());
    };
    const pqxx::result result = connection.run(operation);
    return result.affected_rows() == 1;
}

std::vector<std::unique_ptr<User>> PostgresUserRepository::findAll() const
{
    const auto operation = [&](pqxx::work& transaction) {
        return transaction.exec(std::string(selectUserColumns) + "ORDER BY u.id");
    };
    const pqxx::result result = connection.run(operation);

    std::vector<std::unique_ptr<User>> users;
    for (const pqxx::row& row : result) {
        users.push_back(userFromRow(row));
    }
    return users;
}

bool PostgresUserRepository::checkConnection() const
{
    try {
        connection.run([](pqxx::work& transaction) { return transaction.exec("SELECT 1"); });
        return true;
    } catch (const std::exception&) { // GCOVR_EXCL_LINE database stopped while running
        return false; // GCOVR_EXCL_LINE
    } // GCOVR_EXCL_LINE
}

std::unique_ptr<User> PostgresUserRepository::findOne(const std::string& condition,
                                                      const std::string& value) const
{
    const auto operation = [&](pqxx::work& transaction) {
        return executeQuery(transaction, std::string(selectUserColumns) + condition, value);
    };
    const pqxx::result result = connection.run(operation);

    if (result.empty()) {
        return nullptr;
    }
    return userFromRow(result[0]);
}
