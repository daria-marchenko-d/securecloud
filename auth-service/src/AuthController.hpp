#pragma once

#include <crow.h>

#include "AuthService.hpp"

// Turns HTTP requests on /auth/... and /health into AuthService calls and JSON answers.
class AuthController {
public:
    explicit AuthController(AuthService& authService);

    void registerRoutes(crow::SimpleApp& application);

private:
    crow::response handleRegister(const crow::request& request);
    crow::response handleLogin(const crow::request& request);
    crow::response handleRefresh(const crow::request& request);
    crow::response handleLogout(const crow::request& request);
    crow::response handleValidate(const crow::request& request);
    crow::response handlePermissions(const crow::request& request);
    crow::response handleRevoke(const crow::request& request);
    crow::response handleChangePassword(const crow::request& request);
    crow::response handleAdminAction(const crow::request& request,
                                     std::int64_t targetIdentifier,
                                     Permission permission);
    crow::response handleListUsers(const crow::request& request);
    crow::response handleHealth();

    AuthService& authService;
};
