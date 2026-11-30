#include "PostgresConnection.hpp"

#include <utility>

PostgresConnection::PostgresConnection(std::string connectionString)
    : connectionString(std::move(connectionString)),
      connection(std::make_unique<pqxx::connection>(this->connectionString))
{
}

pqxx::result PostgresConnection::run(const Operation& operation)
{
    try {
        return runOnce(operation);
    } catch (const pqxx::broken_connection&) {
        connection = std::make_unique<pqxx::connection>(connectionString);
        return runOnce(operation);
    }
}

pqxx::result PostgresConnection::runOnce(const Operation& operation)
{
    pqxx::work transaction(*connection);
    pqxx::result result = operation(transaction);
    transaction.commit();  // nothing is saved if the operation threw
    return result;
}
