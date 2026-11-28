#include <gtest/gtest.h>

#include <memory>

#include "PasswordHasher.hpp"
#include "User.hpp"

namespace {

User makeUser(const std::string& password)
{
    return User(7, "dari@mail.com", PasswordHasher::hash(password), Role::User, "Dari", "Marchenko");
}

Admin makeAdmin()
{
    return Admin(1, "admin@mail.com", PasswordHasher::hash("AdminPassword123"), "Admin", "SecureCloud");
}

}

TEST(UserTest, ConstructorFillsFieldsAndDefaults)
{
    const User user = makeUser("CorrectPassword123");

    EXPECT_EQ(user.getIdentifier(), 7);
    EXPECT_EQ(user.getEmail(), "dari@mail.com");
    EXPECT_EQ(user.getRole(), Role::User);
    EXPECT_EQ(user.getFirstName(), "Dari");
    EXPECT_EQ(user.getLastName(), "Marchenko");
    EXPECT_EQ(user.getStatus(), UserStatus::Offline);
    EXPECT_EQ(user.getStatusVisibility(), StatusVisibility::Contacts);
    EXPECT_FALSE(user.getIsBlocked());
    EXPECT_EQ(user.getTokenVersion(), 1);
}

TEST(UserTest, VerifyPassword)
{
    const User user = makeUser("CorrectPassword123");

    EXPECT_TRUE(user.verifyPassword("CorrectPassword123"));
    EXPECT_FALSE(user.verifyPassword("WrongPassword123"));
}

TEST(UserTest, ChangePasswordRequiresCorrectOldPassword)
{
    User user = makeUser("CorrectPassword123");

    EXPECT_FALSE(user.changePassword("WrongPassword123", "NewPassword12345"));
    EXPECT_TRUE(user.verifyPassword("CorrectPassword123"));
    EXPECT_EQ(user.getTokenVersion(), 1);
}

TEST(UserTest, ChangePasswordRejectsShortPassword)
{
    User user = makeUser("CorrectPassword123");

    EXPECT_FALSE(user.changePassword("CorrectPassword123", "short"));
    EXPECT_TRUE(user.verifyPassword("CorrectPassword123"));
}

TEST(UserTest, ChangePasswordReplacesHashAndRevokesTokens)
{
    User user = makeUser("CorrectPassword123");

    EXPECT_TRUE(user.changePassword("CorrectPassword123", "NewPassword12345"));
    EXPECT_TRUE(user.verifyPassword("NewPassword12345"));
    EXPECT_FALSE(user.verifyPassword("CorrectPassword123"));
    EXPECT_EQ(user.getTokenVersion(), 2);
}

TEST(UserTest, UpdateStatus)
{
    User user = makeUser("CorrectPassword123");

    user.updateStatus(UserStatus::Busy);

    EXPECT_EQ(user.getStatus(), UserStatus::Busy);
}

TEST(AdminTest, AdminAlwaysHasAdminRole)
{
    const Admin admin = makeAdmin();

    EXPECT_EQ(admin.getRole(), Role::Admin);
}

TEST(AdminTest, BlockAndUnblockUser)
{
    const Admin admin = makeAdmin();
    User user = makeUser("CorrectPassword123");

    admin.blockUser(user);
    EXPECT_TRUE(user.getIsBlocked());
    EXPECT_EQ(user.getTokenVersion(), 2);

    admin.unblockUser(user);
    EXPECT_FALSE(user.getIsBlocked());
}

TEST(AdminTest, RevokeAccessIncrementsTokenVersion)
{
    const Admin admin = makeAdmin();
    User user = makeUser("CorrectPassword123");

    admin.revokeAccess(user);

    EXPECT_EQ(user.getTokenVersion(), 2);
}

TEST(AdminTest, AdminCanBeDeletedThroughUserPointer)
{
    std::unique_ptr<User> user = std::make_unique<Admin>(makeAdmin());

    EXPECT_EQ(user->getRole(), Role::Admin);
}

TEST(ConversionTest, RoleRoundTrip)
{
    EXPECT_EQ(roleToString(Role::Admin), "ADMIN");
    EXPECT_EQ(roleToString(Role::User), "USER");
    EXPECT_EQ(roleFromString("ADMIN"), Role::Admin);
    EXPECT_EQ(roleFromString("USER"), Role::User);
    EXPECT_THROW(roleFromString("MODERATOR"), std::invalid_argument);
}

TEST(ConversionTest, StatusAndVisibilityRoundTrip)
{
    EXPECT_EQ(userStatusFromString(userStatusToString(UserStatus::Away)), UserStatus::Away);
    EXPECT_EQ(statusVisibilityFromString(statusVisibilityToString(StatusVisibility::Nobody)),
              StatusVisibility::Nobody);
    EXPECT_THROW(userStatusFromString("SLEEPING"), std::invalid_argument);
}
