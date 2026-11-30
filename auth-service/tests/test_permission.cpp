#include <gtest/gtest.h>

#include "PermissionService.hpp"

TEST(PermissionServiceTest, UserHasOwnAndServiceActions)
{
    EXPECT_TRUE(PermissionService::hasPermission(Role::User, Permission::ChangeOwnPassword));
    EXPECT_TRUE(PermissionService::hasPermission(Role::User, Permission::UpdateOwnStatus));
    EXPECT_TRUE(PermissionService::hasPermission(Role::User, Permission::RevokeOwnAccess));
    EXPECT_TRUE(PermissionService::hasPermission(Role::User, Permission::SendMessage));
    EXPECT_TRUE(PermissionService::hasPermission(Role::User, Permission::CreateChat));
    EXPECT_TRUE(PermissionService::hasPermission(Role::User, Permission::UploadFile));
    EXPECT_TRUE(PermissionService::hasPermission(Role::User, Permission::DownloadFile));
}

TEST(PermissionServiceTest, UserHasNoAdminActions)
{
    EXPECT_FALSE(PermissionService::hasPermission(Role::User, Permission::BlockUser));
    EXPECT_FALSE(PermissionService::hasPermission(Role::User, Permission::UnblockUser));
    EXPECT_FALSE(PermissionService::hasPermission(Role::User, Permission::RevokeAccess));
    EXPECT_FALSE(PermissionService::hasPermission(Role::User, Permission::ListUsers));
    EXPECT_FALSE(PermissionService::hasPermission(Role::User, Permission::ViewAuditLogs));
    EXPECT_FALSE(PermissionService::hasPermission(Role::User, Permission::ManageDeployment));
}

TEST(PermissionServiceTest, AdminHasEveryPermission)
{
    EXPECT_TRUE(PermissionService::hasPermission(Role::Admin, Permission::BlockUser));
    EXPECT_TRUE(PermissionService::hasPermission(Role::Admin, Permission::ListUsers));
    EXPECT_TRUE(PermissionService::hasPermission(Role::Admin, Permission::SendMessage));
}

TEST(PermissionServiceTest, OwnActionOnlyOnYourself)
{
    EXPECT_TRUE(PermissionService::canActOnUser(Role::User, 5, Permission::ChangeOwnPassword, 5));
    EXPECT_FALSE(PermissionService::canActOnUser(Role::User, 5, Permission::ChangeOwnPassword, 6));
}

TEST(PermissionServiceTest, AdminActionOnlyOnOtherUsers)
{
    EXPECT_TRUE(PermissionService::canActOnUser(Role::Admin, 1, Permission::BlockUser, 5));
    EXPECT_FALSE(PermissionService::canActOnUser(Role::Admin, 1, Permission::BlockUser, 1));
    EXPECT_FALSE(PermissionService::canActOnUser(Role::User, 5, Permission::BlockUser, 6));
}

TEST(PermissionServiceTest, UserTargetedPermissions)
{
    EXPECT_TRUE(PermissionService::isUserTargeted(Permission::BlockUser));
    EXPECT_TRUE(PermissionService::isUserTargeted(Permission::ChangeOwnPassword));
    EXPECT_FALSE(PermissionService::isUserTargeted(Permission::UploadFile));
    EXPECT_FALSE(PermissionService::isUserTargeted(Permission::ListUsers));
}

TEST(PermissionServiceTest, NamesRoundTrip)
{
    const Permission all[] = {
        Permission::ChangeOwnPassword, Permission::UpdateOwnStatus, Permission::RevokeOwnAccess,
        Permission::SendMessage, Permission::CreateChat, Permission::UploadFile,
        Permission::DownloadFile, Permission::BlockUser, Permission::UnblockUser,
        Permission::RevokeAccess, Permission::ListUsers, Permission::ViewAuditLogs,
        Permission::ManageDeployment};
    for (const Permission permission : all) {
        const auto parsed = permissionFromString(permissionToString(permission));
        ASSERT_TRUE(parsed.has_value());
        EXPECT_EQ(*parsed, permission);
    }
    EXPECT_EQ(permissionToString(Permission::BlockUser), "BLOCK_USER");
    EXPECT_FALSE(permissionFromString("DELETE_EVERYTHING").has_value());
}
