#include <gtest/gtest.h>

#include <crow.h>

#include <string>

#include "AuthController.hpp"
#include "AuthTestEnvironment.hpp"

namespace {

// Sends a request to the routes without network (Crow handle_full).
class ControllerTest : public ::testing::Test {
protected:
    ControllerTest() : controller(environment.authService)
    {
        application.loglevel(crow::LogLevel::Critical);
        controller.registerRoutes(application);
        application.validate();
    }

    crow::response send(crow::HTTPMethod method,
                        const std::string& url,
                        const std::string& body = "",
                        const std::string& token = "")
    {
        crow::request request;
        request.method = method;
        request.url = url;
        request.raw_url = url;
        request.body = body;
        if (!token.empty()) {
            request.add_header("Authorization", "Bearer " + token);
        }
        crow::response response;
        application.handle_full(request, response);
        return response;
    }

    crow::json::rvalue sendJson(crow::HTTPMethod method,
                                const std::string& url,
                                const std::string& body,
                                const std::string& token,
                                int expectedStatus)
    {
        const crow::response response = send(method, url, body, token);
        EXPECT_EQ(response.code, expectedStatus) << url << " " << response.body;
        return crow::json::load(response.body);
    }

    std::string registerAndLogin(const std::string& email)
    {
        send(crow::HTTPMethod::Post, "/auth/register",
             R"({"email":")" + email + R"(","password":"UserPassword123","firstName":"Dari","lastName":"Marchenko"})");
        const crow::json::rvalue login = sendJson(crow::HTTPMethod::Post, "/auth/login",
            R"({"email":")" + email + R"(","password":"UserPassword123"})", "", 200);
        return std::string(login["token"].s());
    }

    std::string adminToken()
    {
        const crow::json::rvalue login = sendJson(crow::HTTPMethod::Post, "/auth/login",
            R"({"email":"admin@test.com","password":"AdminPassword123"})", "", 200);
        return std::string(login["token"].s());
    }

    AuthTestEnvironment environment;
    AuthController controller;
    crow::SimpleApp application;
};

}

TEST_F(ControllerTest, RegisterAnswers201Then409)
{
    const std::string body =
        R"({"email":"dari@test.com","password":"UserPassword123","firstName":"Dari","lastName":"Marchenko"})";
    const crow::json::rvalue created = sendJson(crow::HTTPMethod::Post, "/auth/register", body, "", 201);
    EXPECT_GT(created["userIdentifier"].i(), 0);

    const crow::json::rvalue conflict = sendJson(crow::HTTPMethod::Post, "/auth/register", body, "", 409);
    EXPECT_EQ(std::string(conflict["error"].s()), "EMAIL_ALREADY_USED");
}

TEST_F(ControllerTest, BodyThatIsNotJsonAnswers400)
{
    sendJson(crow::HTTPMethod::Post, "/auth/register", "not json", "", 400);
    sendJson(crow::HTTPMethod::Post, "/auth/login", "[1,2]", "", 400);
    sendJson(crow::HTTPMethod::Post, "/auth/refresh", "", "", 400);
    sendJson(crow::HTTPMethod::Post, "/auth/change-password", "x", "", 400);
    sendJson(crow::HTTPMethod::Post, "/auth/permissions", "x", "", 400);
    sendJson(crow::HTTPMethod::Post, "/auth/revoke", "x", "", 400);
}

TEST_F(ControllerTest, FieldOfWrongTypeIsTreatedAsMissing)
{
    sendJson(crow::HTTPMethod::Post, "/auth/register",
             R"({"email":5,"password":"UserPassword123","firstName":"Dari","lastName":"Marchenko"})",
             "", 400);
}

TEST_F(ControllerTest, LoginAnswersTokensOr401)
{
    registerAndLogin("dari@test.com");
    const crow::json::rvalue login = sendJson(crow::HTTPMethod::Post, "/auth/login",
        R"({"email":"dari@test.com","password":"UserPassword123"})", "", 200);
    EXPECT_EQ(std::string(login["role"].s()), "USER");
    EXPECT_EQ(std::string(login["refreshToken"].s()).size(), 64u);

    const crow::json::rvalue wrong = sendJson(crow::HTTPMethod::Post, "/auth/login",
        R"({"email":"dari@test.com","password":"WrongPassword123"})", "", 401);
    EXPECT_EQ(std::string(wrong["error"].s()), "INVALID_CREDENTIALS");
}

TEST_F(ControllerTest, LockedLoginAnswers429)
{
    registerAndLogin("dari@test.com");
    for (int attempt = 0; attempt < 3; ++attempt) {
        send(crow::HTTPMethod::Post, "/auth/login",
             R"({"email":"dari@test.com","password":"WrongPassword123"})");
    }
    const crow::json::rvalue locked = sendJson(crow::HTTPMethod::Post, "/auth/login",
        R"({"email":"dari@test.com","password":"UserPassword123"})", "", 429);
    EXPECT_EQ(std::string(locked["error"].s()), "TOO_MANY_ATTEMPTS");
}

TEST_F(ControllerTest, ValidateAndVerifyAnswerUser)
{
    const std::string token = registerAndLogin("dari@test.com");
    const crow::json::rvalue validated = sendJson(crow::HTTPMethod::Get, "/auth/validate", "", token, 200);
    EXPECT_EQ(std::string(validated["role"].s()), "USER");
    sendJson(crow::HTTPMethod::Get, "/auth/verify", "", token, 200);

    const crow::json::rvalue missing = sendJson(crow::HTTPMethod::Get, "/auth/validate", "", "", 401);
    EXPECT_EQ(std::string(missing["error"].s()), "INVALID_TOKEN");
}

TEST_F(ControllerTest, RefreshAnswersNewTokens)
{
    send(crow::HTTPMethod::Post, "/auth/register",
         R"({"email":"dari@test.com","password":"UserPassword123","firstName":"Dari","lastName":"Marchenko"})");
    const crow::json::rvalue login = sendJson(crow::HTTPMethod::Post, "/auth/login",
        R"({"email":"dari@test.com","password":"UserPassword123"})", "", 200);
    const std::string refreshToken(login["refreshToken"].s());

    const crow::json::rvalue refreshed = sendJson(crow::HTTPMethod::Post, "/auth/refresh",
        R"({"refreshToken":")" + refreshToken + R"("})", "", 200);
    EXPECT_NE(std::string(refreshed["refreshToken"].s()), refreshToken);

    sendJson(crow::HTTPMethod::Post, "/auth/refresh",
             R"({"refreshToken":")" + refreshToken + R"("})", "", 401);
}

TEST_F(ControllerTest, PermissionsAnswerAllowedOrNot)
{
    const std::string token = registerAndLogin("dari@test.com");
    const crow::json::rvalue allowed = sendJson(crow::HTTPMethod::Post, "/auth/permissions",
        R"({"permission":"UPLOAD_FILE"})", token, 200);
    EXPECT_TRUE(allowed["allowed"].b());
    EXPECT_EQ(std::string(allowed["permission"].s()), "UPLOAD_FILE");

    const crow::json::rvalue denied = sendJson(crow::HTTPMethod::Post, "/auth/permissions",
        R"({"permission":"BLOCK_USER","targetUserIdentifier":1})", token, 200);
    EXPECT_FALSE(denied["allowed"].b());

    sendJson(crow::HTTPMethod::Post, "/auth/permissions", R"({"permission":"FLY"})", token, 400);
    sendJson(crow::HTTPMethod::Post, "/auth/permissions", R"({"permission":"UPLOAD_FILE"})", "", 401);
}

TEST_F(ControllerTest, RevokeOwnAndOtherTokens)
{
    const std::string userToken = registerAndLogin("dari@test.com");
    const std::string otherToken = registerAndLogin("other@test.com");
    const std::string admin = adminToken();

    EXPECT_EQ(send(crow::HTTPMethod::Post, "/auth/revoke", "", userToken).code, 204);
    sendJson(crow::HTTPMethod::Get, "/auth/validate", "", userToken, 401);

    const auto otherIdentifier = environment.userRepository.findByEmail("other@test.com")->getIdentifier();
    EXPECT_EQ(send(crow::HTTPMethod::Post, "/auth/revoke",
                   R"({"userIdentifier":)" + std::to_string(otherIdentifier) + "}", admin).code, 204);
    sendJson(crow::HTTPMethod::Get, "/auth/validate", "", otherToken, 401);

    sendJson(crow::HTTPMethod::Post, "/auth/revoke", R"({"userIdentifier":1})", "garbage", 401);
}

TEST_F(ControllerTest, LogoutAndChangePassword)
{
    const std::string token = registerAndLogin("dari@test.com");
    const crow::json::rvalue changed = sendJson(crow::HTTPMethod::Post, "/auth/change-password",
        R"({"oldPassword":"UserPassword123","newPassword":"NewPassword12345"})", token, 200);
    const std::string newToken(changed["token"].s());

    sendJson(crow::HTTPMethod::Post, "/auth/change-password",
             R"({"oldPassword":"Wrong","newPassword":"NewPassword12345"})", newToken, 401);

    EXPECT_EQ(send(crow::HTTPMethod::Post, "/auth/logout", "", newToken).code, 204);
    sendJson(crow::HTTPMethod::Post, "/auth/logout", "", newToken, 401);
}

TEST_F(ControllerTest, AdminActionsAndUserList)
{
    registerAndLogin("dari@test.com");
    const auto identifier = environment.userRepository.findByEmail("dari@test.com")->getIdentifier();
    const std::string admin = adminToken();
    const std::string base = "/auth/users/" + std::to_string(identifier);

    EXPECT_EQ(send(crow::HTTPMethod::Post, base + "/block", "", admin).code, 204);
    sendJson(crow::HTTPMethod::Post, "/auth/login",
             R"({"email":"dari@test.com","password":"UserPassword123"})", "", 403);
    EXPECT_EQ(send(crow::HTTPMethod::Post, base + "/unblock", "", admin).code, 204);
    EXPECT_EQ(send(crow::HTTPMethod::Post, base + "/revoke", "", admin).code, 204);
    sendJson(crow::HTTPMethod::Post, "/auth/users/999/block", "", admin, 404);

    const crow::json::rvalue list = sendJson(crow::HTTPMethod::Get, "/auth/users", "", admin, 200);
    ASSERT_EQ(list["users"].size(), 2u);
    EXPECT_EQ(std::string(list["users"][1]["email"].s()), "dari@test.com");
    EXPECT_FALSE(list["users"][1]["isBlocked"].b());
    EXPECT_FALSE(list["users"][1].has("passwordHash"));

    const std::string userToken = registerAndLogin("other@test.com");
    sendJson(crow::HTTPMethod::Get, "/auth/users", "", userToken, 403);
    sendJson(crow::HTTPMethod::Post, base + "/block", "", userToken, 403);
}

TEST_F(ControllerTest, HealthAnswers200Or503)
{
    const crow::json::rvalue healthy = sendJson(crow::HTTPMethod::Get, "/health", "", "", 200);
    EXPECT_EQ(std::string(healthy["status"].s()), "ok");

    environment.userRepository.isConnectionAvailable = false;
    const crow::json::rvalue down = sendJson(crow::HTTPMethod::Get, "/health", "", "", 503);
    EXPECT_EQ(std::string(down["database"].s()), "unreachable");
}

TEST_F(ControllerTest, UnexpectedExceptionAnswers500)
{
    environment.userRepository.throwOnNextCall = true;
    const crow::json::rvalue failed = sendJson(crow::HTTPMethod::Post, "/auth/login",
        R"({"email":"dari@test.com","password":"UserPassword123"})", "", 500);
    EXPECT_EQ(std::string(failed["error"].s()), "INTERNAL_ERROR");
}
