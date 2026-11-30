#pragma once

#include <cstdint>
#include <optional>
#include <string>

#include "Role.hpp"

// Actions that can be checked with POST /auth/permissions.
// Own actions: on yourself only. Admin actions on users: on other users only.
enum class Permission {
    // own actions (User and Admin)
    ChangeOwnPassword,
    UpdateOwnStatus,
    RevokeOwnAccess,
    // actions of other services (User and Admin)
    SendMessage,
    CreateChat,
    UploadFile,
    DownloadFile,
    // admin actions on another user
    BlockUser,
    UnblockUser,
    RevokeAccess,
    // other admin actions
    ListUsers,
    ViewAuditLogs,
    ManageDeployment
};

// Decides who may do what. Only two roles: User and Admin.
class PermissionService {
public:
    static bool hasPermission(Role role, Permission permission);

    // Own actions only on yourself; admin actions only on other users.
    static bool canActOnUser(Role actorRole,
                             std::int64_t actorIdentifier,
                             Permission permission,
                             std::int64_t targetIdentifier);
    
    // true = the permission is about one user (needs a target identifier)
    static bool isUserTargeted(Permission permission);
    static bool isOwnAction(Permission permission);
};

// "BLOCK_USER" <-> Permission::BlockUser; std::nullopt = unknown name
std::optional<Permission> permissionFromString(const std::string& text);
std::string permissionToString(Permission permission);
