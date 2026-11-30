#pragma once

#include <functional>
#include <memory>
#include <string>

#include <pqxx/pqxx>

// One PostgreSQL connection that reconnects by itself.
// If the database was restarted, the first query fails with broken_connection:
// the connection is opened again and the query is run a second time.
class PostgresConnection {
public:
    using Operation = std::function<pqxx::result(pqxx::work&)>;

    explicit PostgresConnection(std::string connectionString);

    // Runs operation inside one transaction and commits it.
    pqxx::result run(const Operation& operation);

private:
    pqxx::result runOnce(const Operation& operation);

    std::string connectionString;
    std::unique_ptr<pqxx::connection> connection;
};
