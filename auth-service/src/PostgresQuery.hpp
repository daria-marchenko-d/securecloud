#pragma once

#include <string>

#include <pqxx/pqxx>

// exec_params is deprecated since libpqxx 7.10, exec(query, params) does not exist before it
template<typename... Values>
pqxx::result executeQuery(pqxx::work& transaction, const std::string& query, const Values&... values)
{
#if PQXX_VERSION_MAJOR > 7 || (PQXX_VERSION_MAJOR == 7 && PQXX_VERSION_MINOR >= 10)
    return transaction.exec(query, pqxx::params{values...});
#else
    return transaction.exec_params(query, values...);
#endif
}
