#include "PostgresUserRepository.hpp"

#include <stdexcept>

namespace {

// Role names from database/seeds/001_roles.sql
const char* const adminRoleName = "admin";
const char* const defaultRoleName = "terrain";

const char* const selectUserColumns =
    "SELECT u.id, u.email, u.password_hash, u.first_name, u.last_name, "
    "       u.is_active, u.token_version, "
    "       EXISTS (SELECT 1 FROM user_roles ur JOIN roles r ON r.id = ur.role_id "
    "               WHERE ur.user_id = u.id AND r.name = 'admin') AS is_admin "
    "FROM users u ";

// exec_params is deprecated since libpqxx 7.10, exec(query, params) does not exist before it
template<typename... Values>
pqxx::result execute(pqxx::work& transaction, const std::string& query, const Values&... values)
{
#if PQXX_VERSION_MAJOR > 7 || (PQXX_VERSION_MAJOR == 7 && PQXX_VERSION_MINOR >= 10)
    return transaction.exec(query, pqxx::params{values...});
#else
    return transaction.exec_params(query, values...);
#endif
}

std::unique_ptr<User> userFromRow(const pqxx::row& row)
{
    const auto identifier = row["id"].as<std::int64_t>();
    auto email = row["email"].as<std::string>();
    auto passwordHash = row["password_hash"].as<std::string>();
    auto firstName = row["first_name"].as<std::string>();
    auto lastName = row["last_name"].as<std::string>();
    const bool isBlocked = !row["is_active"].as<bool>();
    const int tokenVersion = row["token_version"].as<int>();

    if (row["is_admin"].as<bool>()) {
        return std::make_unique<Admin>(identifier, std::move(email), std::move(passwordHash),
                                       std::move(firstName), std::move(lastName),
                                       UserStatus::Offline, StatusVisibility::Contacts,
                                       isBlocked, tokenVersion);
    }
    return std::make_unique<User>(identifier, std::move(email), std::move(passwordHash),
                                  Role::User, std::move(firstName), std::move(lastName),
                                  UserStatus::Offline, StatusVisibility::Contacts,
                                  isBlocked, tokenVersion);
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
    pqxx::work transaction(connection);
    const pqxx::result result = execute(transaction,
        "SELECT EXISTS (SELECT 1 FROM users WHERE email = $1)", email);
    transaction.commit();
    return result[0][0].as<bool>();
}

std::int64_t PostgresUserRepository::create(const User& user)
{
    pqxx::work transaction(connection);

    const pqxx::result inserted = execute(transaction,
        "INSERT INTO users (email, password_hash, first_name, last_name, is_active, token_version) "
        "VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
        user.getEmail(), user.getPasswordHash(), user.getFirstName(), user.getLastName(),
        !user.getIsBlocked(), user.getTokenVersion());
    const auto newIdentifier = inserted[0][0].as<std::int64_t>();

    const std::string roleName = user.getRole() == Role::Admin ? adminRoleName : defaultRoleName;
    const pqxx::result roleLink = execute(transaction,
        "INSERT INTO user_roles (user_id, role_id) SELECT $1, id FROM roles WHERE name = $2",
        newIdentifier, roleName);
    if (roleLink.affected_rows() != 1) {
        throw std::runtime_error("Role '" + roleName
                                 + "' not found: run database/seeds/001_roles.sql");
    }

    transaction.commit();  // nothing is saved if anything above failed
    return newIdentifier;
}

bool PostgresUserRepository::update(const User& user)
{
    pqxx::work transaction(connection);
    const pqxx::result result = execute(transaction,
        "UPDATE users SET email = $2, password_hash = $3, first_name = $4, last_name = $5, "
        "is_active = $6, token_version = $7, updated_at = CURRENT_TIMESTAMP "
        "WHERE id = $1",
        user.getIdentifier(), user.getEmail(), user.getPasswordHash(),
        user.getFirstName(), user.getLastName(), !user.getIsBlocked(), user.getTokenVersion());
    transaction.commit();
    return result.affected_rows() == 1;
}

std::unique_ptr<User> PostgresUserRepository::findOne(const std::string& condition,
                                                      const std::string& value) const
{
    pqxx::work transaction(connection);
    const pqxx::result result = execute(transaction,
        std::string(selectUserColumns) + condition, value);
    transaction.commit();

    if (result.empty()) {
        return nullptr;
    }
    return userFromRow(result[0]);
}
