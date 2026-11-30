#include "PermissionService.hpp"

#include <array>
#include <utility>

namespace {

const std::array<std::pair<Permission, const char*>, 13> permissionNames = {{
    {Permission::ChangeOwnPassword, "CHANGE_OWN_PASSWORD"},
    {Permission::UpdateOwnStatus, "UPDATE_OWN_STATUS"},
    {Permission::RevokeOwnAccess, "REVOKE_OWN_ACCESS"},
    {Permission::SendMessage, "SEND_MESSAGE"},
    {Permission::CreateChat, "CREATE_CHAT"},
    {Permission::UploadFile, "UPLOAD_FILE"},
    {Permission::DownloadFile, "DOWNLOAD_FILE"},
    {Permission::BlockUser, "BLOCK_USER"},
    {Permission::UnblockUser, "UNBLOCK_USER"},
    {Permission::RevokeAccess, "REVOKE_ACCESS"},
    {Permission::ListUsers, "LIST_USERS"},
    {Permission::ViewAuditLogs, "VIEW_AUDIT_LOGS"},
    {Permission::ManageDeployment, "MANAGE_DEPLOYMENT"},
}};

bool isUserServiceAction(Permission permission)
{
    return permission == Permission::SendMessage
        || permission == Permission::CreateChat
        || permission == Permission::UploadFile
        || permission == Permission::DownloadFile;
}

}

bool PermissionService::isOwnAction(Permission permission)
{
    return permission == Permission::ChangeOwnPassword
        || permission == Permission::UpdateOwnStatus
        || permission == Permission::RevokeOwnAccess;
}

bool PermissionService::isUserTargeted(Permission permission)
{
    return isOwnAction(permission)
        || permission == Permission::BlockUser
        || permission == Permission::UnblockUser
        || permission == Permission::RevokeAccess;
}

bool PermissionService::hasPermission(Role role, Permission permission)
{
    if (role == Role::Admin) {
        return true;
    }
    return isOwnAction(permission) || isUserServiceAction(permission);
}

bool PermissionService::canActOnUser(Role actorRole,
                                     std::int64_t actorIdentifier,
                                     Permission permission,
                                     std::int64_t targetIdentifier)
{
    if (!hasPermission(actorRole, permission)) {
        return false;
    }
    if (isOwnAction(permission)) {
        return actorIdentifier == targetIdentifier;
    }
    return actorIdentifier != targetIdentifier;
}

std::optional<Permission> permissionFromString(const std::string& text)
{
    for (const auto& [permission, name] : permissionNames) {
        if (text == name) {
            return permission;
        }
    }
    return std::nullopt;
}

std::string permissionToString(Permission permission)
{
    for (const auto& [knownPermission, name] : permissionNames) {
        if (knownPermission == permission) {
            return name;
        }
    }
    return ""; // GCOVR_EXCL_LINE every enum value has a name
}