#include "AuthController.hpp"

#include <cstdint>
#include <exception>
#include <functional>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

namespace {

int httpStatusFor(AuthStatus status)
{
    switch (status) {
    case AuthStatus::Success:            return 200; // GCOVR_EXCL_LINE errors only
    case AuthStatus::InvalidInput:       return 400;
    case AuthStatus::InvalidCredentials: return 401;
    case AuthStatus::InvalidToken:       return 401;
    case AuthStatus::AccountBlocked:     return 403;
    case AuthStatus::Forbidden:          return 403;
    case AuthStatus::UserNotFound:       return 404;
    case AuthStatus::EmailAlreadyUsed:   return 409;
    case AuthStatus::TooManyAttempts:    return 429;
    }
    return 500; // GCOVR_EXCL_LINE every enum value is handled above
}

std::string errorCodeFor(AuthStatus status)
{
    switch (status) {
    case AuthStatus::Success:            return "SUCCESS"; // GCOVR_EXCL_LINE errors only
    case AuthStatus::InvalidInput:       return "INVALID_INPUT";
    case AuthStatus::InvalidCredentials: return "INVALID_CREDENTIALS";
    case AuthStatus::InvalidToken:       return "INVALID_TOKEN";
    case AuthStatus::AccountBlocked:     return "ACCOUNT_BLOCKED";
    case AuthStatus::Forbidden:          return "FORBIDDEN";
    case AuthStatus::UserNotFound:       return "USER_NOT_FOUND";
    case AuthStatus::EmailAlreadyUsed:   return "EMAIL_ALREADY_USED";
    case AuthStatus::TooManyAttempts:    return "TOO_MANY_ATTEMPTS";
    }
    return "INTERNAL_ERROR"; // GCOVR_EXCL_LINE every enum value is handled above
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

// An unexpected exception (for example the database is down) gives a JSON 500 answer.
crow::response runSafely(const std::function<crow::response()>& handler)
{
    try {
        return handler();
    } catch (const std::exception& error) {
        std::cerr << "[auth-service] internal error: " << error.what() << std::endl;
        crow::json::wvalue body;
        body["error"] = "INTERNAL_ERROR";
        return jsonResponse(500, std::move(body));
    }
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

// Missing or non-number field gives nullopt.
std::optional<std::int64_t> integerField(const crow::json::rvalue& body, const char* fieldName)
{
    if (!body.has(fieldName) || body[fieldName].t() != crow::json::type::Number) {
        return std::nullopt;
    }
    return body[fieldName].i();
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

crow::json::wvalue tokensAnswer(const AuthResult& result)
{
    crow::json::wvalue answer;
    answer["token"] = result.token;
    answer["refreshToken"] = result.refreshToken;
    answer["userIdentifier"] = result.userIdentifier;
    answer["role"] = roleToString(result.role);
    return answer;
}

}

AuthController::AuthController(AuthService& authService)
    : authService(authService)
{
}

void AuthController::registerRoutes(crow::SimpleApp& application)
{
    CROW_ROUTE(application, "/auth/register").methods(crow::HTTPMethod::Post)(
        [this](const crow::request& request) {
            return runSafely([&] { return handleRegister(request); });
        });
    CROW_ROUTE(application, "/auth/login").methods(crow::HTTPMethod::Post)(
        [this](const crow::request& request) {
            return runSafely([&] { return handleLogin(request); });
        });
    CROW_ROUTE(application, "/auth/refresh").methods(crow::HTTPMethod::Post)(
        [this](const crow::request& request) {
            return runSafely([&] { return handleRefresh(request); });
        });
    CROW_ROUTE(application, "/auth/logout").methods(crow::HTTPMethod::Post)(
        [this](const crow::request& request) {
            return runSafely([&] { return handleLogout(request); });
        });
    // /auth/validate is the name from the specification, /auth/verify is kept for old clients
    CROW_ROUTE(application, "/auth/validate").methods(crow::HTTPMethod::Get)(
        [this](const crow::request& request) {
            return runSafely([&] { return handleValidate(request); });
        });
    CROW_ROUTE(application, "/auth/verify").methods(crow::HTTPMethod::Get)(
        [this](const crow::request& request) {
            return runSafely([&] { return handleValidate(request); });
        });
    CROW_ROUTE(application, "/auth/permissions").methods(crow::HTTPMethod::Post)(
        [this](const crow::request& request) {
            return runSafely([&] { return handlePermissions(request); });
        });
    CROW_ROUTE(application, "/auth/revoke").methods(crow::HTTPMethod::Post)(
        [this](const crow::request& request) {
            return runSafely([&] { return handleRevoke(request); });
        });
    CROW_ROUTE(application, "/auth/change-password").methods(crow::HTTPMethod::Post)(
        [this](const crow::request& request) {
            return runSafely([&] { return handleChangePassword(request); });
        });
    CROW_ROUTE(application, "/auth/users").methods(crow::HTTPMethod::Get)(
        [this](const crow::request& request) {
            return runSafely([&] { return handleListUsers(request); });
        });
    CROW_ROUTE(application, "/auth/users/<int>/block").methods(crow::HTTPMethod::Post)(
        [this](const crow::request& request, std::int64_t targetIdentifier) {
            return runSafely([&] { return handleAdminAction(request, targetIdentifier, Permission::BlockUser); });
        });
    CROW_ROUTE(application, "/auth/users/<int>/unblock").methods(crow::HTTPMethod::Post)(
        [this](const crow::request& request, std::int64_t targetIdentifier) {
            return runSafely([&] { return handleAdminAction(request, targetIdentifier, Permission::UnblockUser); });
        });
    CROW_ROUTE(application, "/auth/users/<int>/revoke").methods(crow::HTTPMethod::Post)(
        [this](const crow::request& request, std::int64_t targetIdentifier) {
            return runSafely([&] { return handleAdminAction(request, targetIdentifier, Permission::RevokeAccess); });
        });
    CROW_ROUTE(application, "/health").methods(crow::HTTPMethod::Get)(
        [this]() { return runSafely([&] { return handleHealth(); }); });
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
    return jsonResponse(200, tokensAnswer(result));
}

crow::response AuthController::handleRefresh(const crow::request& request)
{
    const std::optional<crow::json::rvalue> body = readJsonBody(request);
    if (!body.has_value()) {
        return errorResponse(AuthStatus::InvalidInput);
    }

    const AuthResult result = authService.refresh(stringField(*body, "refreshToken"));
    if (result.status != AuthStatus::Success) {
        return errorResponse(result.status);
    }
    return jsonResponse(200, tokensAnswer(result));
}

crow::response AuthController::handleLogout(const crow::request& request)
{
    const AuthStatus status = authService.logout(bearerToken(request));
    if (status != AuthStatus::Success) {
        return errorResponse(status);
    }
    return emptyResponse(204);
}

crow::response AuthController::handleValidate(const crow::request& request)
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

crow::response AuthController::handlePermissions(const crow::request& request)
{
    const std::optional<crow::json::rvalue> body = readJsonBody(request);
    if (!body.has_value()) {
        return errorResponse(AuthStatus::InvalidInput);
    }
    const std::optional<Permission> permission =
        permissionFromString(stringField(*body, "permission"));
    if (!permission.has_value()) {
        return errorResponse(AuthStatus::InvalidInput);
    }

    const PermissionCheckResult result = authService.checkPermission(
        bearerToken(request), *permission, integerField(*body, "targetUserIdentifier"));
    if (result.status != AuthStatus::Success) {
        return errorResponse(result.status);
    }

    crow::json::wvalue answer;
    answer["allowed"] = result.isAllowed;
    answer["permission"] = permissionToString(*permission);
    answer["userIdentifier"] = result.userIdentifier;
    answer["role"] = roleToString(result.role);
    return jsonResponse(200, std::move(answer));
}

crow::response AuthController::handleRevoke(const crow::request& request)
{
    const std::string token = bearerToken(request);

    // No body or no userIdentifier: the caller revokes their own tokens.
    std::optional<std::int64_t> targetIdentifier;
    if (!request.body.empty()) {
        const std::optional<crow::json::rvalue> body = readJsonBody(request);
        if (!body.has_value()) {
            return errorResponse(AuthStatus::InvalidInput);
        }
        targetIdentifier = integerField(*body, "userIdentifier");
    }

    AuthStatus status = AuthStatus::Success;
    if (targetIdentifier.has_value()) {
        status = authService.revokeTokens(token, *targetIdentifier);
    } else {
        status = authService.logout(token);
    }
    if (status != AuthStatus::Success) {
        return errorResponse(status);
    }
    return emptyResponse(204);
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
    return jsonResponse(200, tokensAnswer(result));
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

crow::response AuthController::handleListUsers(const crow::request& request)
{
    const UserListResult result = authService.listUsers(bearerToken(request));
    if (result.status != AuthStatus::Success) {
        return errorResponse(result.status);
    }

    std::vector<crow::json::wvalue> users;
    for (const auto& user : result.users) {
        crow::json::wvalue item;
        item["userIdentifier"] = user->getIdentifier();
        item["email"] = user->getEmail();
        item["firstName"] = user->getFirstName();
        item["lastName"] = user->getLastName();
        item["role"] = roleToString(user->getRole());
        item["isBlocked"] = user->getIsBlocked();
        users.push_back(std::move(item));
    }

    crow::json::wvalue answer;
    answer["users"] = std::move(users);
    return jsonResponse(200, std::move(answer));
}

crow::response AuthController::handleHealth()
{
    crow::json::wvalue answer;
    if (authService.isDatabaseAvailable()) {
        answer["status"] = "ok";
        answer["database"] = "ok";
        return jsonResponse(200, std::move(answer));
    }
    answer["status"] = "unavailable";
    answer["database"] = "unreachable";
    return jsonResponse(503, std::move(answer));
}
