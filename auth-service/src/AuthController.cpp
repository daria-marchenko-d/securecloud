#include "AuthController.hpp"

#include <cstdint>
#include <optional>
#include <string>

namespace {

int httpStatusFor(AuthStatus status)
{
    switch (status) {
    case AuthStatus::Success:            return 200;
    case AuthStatus::InvalidInput:       return 400;
    case AuthStatus::InvalidCredentials: return 401;
    case AuthStatus::InvalidToken:       return 401;
    case AuthStatus::AccountBlocked:     return 403;
    case AuthStatus::Forbidden:          return 403;
    case AuthStatus::UserNotFound:       return 404;
    case AuthStatus::EmailAlreadyUsed:   return 409;
    case AuthStatus::TooManyAttempts:    return 429;
    }
    return 500;
}

std::string errorCodeFor(AuthStatus status)
{
    switch (status) {
    case AuthStatus::Success:            return "SUCCESS";
    case AuthStatus::InvalidInput:       return "INVALID_INPUT";
    case AuthStatus::InvalidCredentials: return "INVALID_CREDENTIALS";
    case AuthStatus::InvalidToken:       return "INVALID_TOKEN";
    case AuthStatus::AccountBlocked:     return "ACCOUNT_BLOCKED";
    case AuthStatus::Forbidden:          return "FORBIDDEN";
    case AuthStatus::UserNotFound:       return "USER_NOT_FOUND";
    case AuthStatus::EmailAlreadyUsed:   return "EMAIL_ALREADY_USED";
    case AuthStatus::TooManyAttempts:    return "TOO_MANY_ATTEMPTS";
    }
    return "INTERNAL_ERROR";
}

crow::response jsonResponse(int httpStatus, crow::json::wvalue body)
{
    crow::response response(httpStatus, body.dump());
    response.set_header("Content-Type", "application/json");
    return response;
}

crow::response errorResponse(AuthStatus status)
{
    crow::json::wvalue body;
    body["error"] = errorCodeFor(status);
    return jsonResponse(httpStatusFor(status), std::move(body));
}

crow::response emptyResponse(int httpStatus)
{
    return crow::response(httpStatus);
}

// Returns nullopt if the body is not a JSON object.
std::optional<crow::json::rvalue> readJsonBody(const crow::request& request)
{
    crow::json::rvalue body = crow::json::load(request.body);
    if (!body || body.t() != crow::json::type::Object) {
        return std::nullopt;
    }
    return body;
}

// Missing or non-string field gives an empty string, which AuthService rejects.
std::string stringField(const crow::json::rvalue& body, const char* fieldName)
{
    if (!body.has(fieldName) || body[fieldName].t() != crow::json::type::String) {
        return "";
    }
    return body[fieldName].s();
}

// "Authorization: Bearer <token>" -> "<token>"
std::string bearerToken(const crow::request& request)
{
    const std::string header = request.get_header_value("Authorization");
    const std::string prefix = "Bearer ";
    if (header.compare(0, prefix.size(), prefix) != 0) {
        return "";
    }
    return header.substr(prefix.size());
}

}

AuthController::AuthController(AuthService& authService)
    : authService(authService)
{
}

void AuthController::registerRoutes(crow::SimpleApp& application)
{
    CROW_ROUTE(application, "/auth/register").methods(crow::HTTPMethod::Post)(
        [this](const crow::request& request) { return handleRegister(request); });

    CROW_ROUTE(application, "/auth/login").methods(crow::HTTPMethod::Post)(
        [this](const crow::request& request) { return handleLogin(request); });

    CROW_ROUTE(application, "/auth/logout").methods(crow::HTTPMethod::Post)(
        [this](const crow::request& request) { return handleLogout(request); });

    CROW_ROUTE(application, "/auth/verify").methods(crow::HTTPMethod::Get)(
        [this](const crow::request& request) { return handleVerify(request); });

    CROW_ROUTE(application, "/auth/change-password").methods(crow::HTTPMethod::Post)(
        [this](const crow::request& request) { return handleChangePassword(request); });

    CROW_ROUTE(application, "/auth/users/<int>/block").methods(crow::HTTPMethod::Post)(
        [this](const crow::request& request, std::int64_t targetIdentifier) {
            return handleAdminAction(request, targetIdentifier, Permission::BlockUser);
        });

    CROW_ROUTE(application, "/auth/users/<int>/unblock").methods(crow::HTTPMethod::Post)(
        [this](const crow::request& request, std::int64_t targetIdentifier) {
            return handleAdminAction(request, targetIdentifier, Permission::UnblockUser);
        });

    CROW_ROUTE(application, "/auth/users/<int>/revoke").methods(crow::HTTPMethod::Post)(
        [this](const crow::request& request, std::int64_t targetIdentifier) {
            return handleAdminAction(request, targetIdentifier, Permission::RevokeAccess);
        });
}

crow::response AuthController::handleRegister(const crow::request& request)
{
    const std::optional<crow::json::rvalue> body = readJsonBody(request);
    if (!body.has_value()) {
        return errorResponse(AuthStatus::InvalidInput);
    }

    const AuthResult result = authService.registerUser(stringField(*body, "email"),
                                                       stringField(*body, "password"),
                                                       stringField(*body, "firstName"),
                                                       stringField(*body, "lastName"));
    if (result.status != AuthStatus::Success) {
        return errorResponse(result.status);
    }

    crow::json::wvalue answer;
    answer["userIdentifier"] = result.userIdentifier;
    return jsonResponse(201, std::move(answer));
}

crow::response AuthController::handleLogin(const crow::request& request)
{
    const std::optional<crow::json::rvalue> body = readJsonBody(request);
    if (!body.has_value()) {
        return errorResponse(AuthStatus::InvalidInput);
    }

    const AuthResult result = authService.login(stringField(*body, "email"),
                                                stringField(*body, "password"));
    if (result.status != AuthStatus::Success) {
        return errorResponse(result.status);
    }

    crow::json::wvalue answer;
    answer["token"] = result.token;
    answer["userIdentifier"] = result.userIdentifier;
    answer["role"] = roleToString(result.role);
    return jsonResponse(200, std::move(answer));
}

crow::response AuthController::handleLogout(const crow::request& request)
{
    const AuthStatus status = authService.logout(bearerToken(request));
    if (status != AuthStatus::Success) {
        return errorResponse(status);
    }
    return emptyResponse(204);
}

crow::response AuthController::handleVerify(const crow::request& request)
{
    const AuthResult result = authService.verifyToken(bearerToken(request));
    if (result.status != AuthStatus::Success) {
        return errorResponse(result.status);
    }

    crow::json::wvalue answer;
    answer["userIdentifier"] = result.userIdentifier;
    answer["role"] = roleToString(result.role);
    return jsonResponse(200, std::move(answer));
}

crow::response AuthController::handleChangePassword(const crow::request& request)
{
    const std::optional<crow::json::rvalue> body = readJsonBody(request);
    if (!body.has_value()) {
        return errorResponse(AuthStatus::InvalidInput);
    }

    const AuthResult result = authService.changePassword(bearerToken(request),
                                                         stringField(*body, "oldPassword"),
                                                         stringField(*body, "newPassword"));
    if (result.status != AuthStatus::Success) {
        return errorResponse(result.status);
    }

    crow::json::wvalue answer;
    answer["token"] = result.token;
    return jsonResponse(200, std::move(answer));
}

crow::response AuthController::handleAdminAction(const crow::request& request,
                                                 std::int64_t targetIdentifier,
                                                 Permission permission)
{
    const std::string adminToken = bearerToken(request);
    AuthStatus status = AuthStatus::InvalidInput;
    if (permission == Permission::BlockUser) {
        status = authService.blockUser(adminToken, targetIdentifier);
    } else if (permission == Permission::UnblockUser) {
        status = authService.unblockUser(adminToken, targetIdentifier);
    } else {
        status = authService.revokeAccess(adminToken, targetIdentifier);
    }

    if (status != AuthStatus::Success) {
        return errorResponse(status);
    }
    return emptyResponse(204);
}
