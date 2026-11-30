#pragma once

#include <crow.h>

#include "AuthService.hpp"

// Turns HTTP requests on /auth/... into AuthService calls and JSON answers.
class AuthController {
public:
    explicit AuthController(AuthService& authService);

    void registerRoutes(crow::SimpleApp& application);

private:
    crow::response handleRegister(const crow::request& request);
    crow::response handleLogin(const crow::request& request);
    crow::response handleLogout(const crow::request& request);
    crow::response handleVerify(const crow::request& request);
    crow::response handleChangePassword(const crow::request& request);
    crow::response handleAdminAction(const crow::request& request,
                                     std::int64_t targetIdentifier,
                                     Permission permission);

    AuthService& authService;
};
