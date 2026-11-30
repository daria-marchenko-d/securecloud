#include <gtest/gtest.h>

#include <stdexcept>

#include "User.hpp"

TEST(UserConversionTest, EveryStatusRoundTrips)
{
    for (const UserStatus status : {UserStatus::Online, UserStatus::Away,
                                    UserStatus::Busy, UserStatus::Offline}) {
        EXPECT_EQ(userStatusFromString(userStatusToString(status)), status);
    }
    EXPECT_EQ(userStatusToString(UserStatus::Online), "ONLINE");
    EXPECT_THROW(userStatusFromString("SLEEPING"), std::invalid_argument);
}

TEST(UserConversionTest, EveryVisibilityRoundTrips)
{
    for (const StatusVisibility visibility : {StatusVisibility::Everyone,
                                              StatusVisibility::Contacts,
                                              StatusVisibility::Nobody}) {
        EXPECT_EQ(statusVisibilityFromString(statusVisibilityToString(visibility)), visibility);
    }
    EXPECT_THROW(statusVisibilityFromString("SECRET"), std::invalid_argument);
}
