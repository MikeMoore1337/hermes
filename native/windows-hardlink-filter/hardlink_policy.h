#ifndef HERMES_HARDLINK_POLICY_H
#define HERMES_HARDLINK_POLICY_H

/* Numeric values from FILE_INFORMATION_CLASS. The driver also checks them
 * against its WDK headers at build time. */
#define HERMES_FILE_LINK_INFORMATION 11u
#define HERMES_FILE_LINK_INFORMATION_BYPASS_ACCESS_CHECK 57u
#define HERMES_FILE_LINK_INFORMATION_EX 72u
#define HERMES_FILE_LINK_INFORMATION_EX_BYPASS_ACCESS_CHECK 73u

static inline int
HermesBlocksFileInformation(unsigned int informationClass)
{
    switch (informationClass) {
    case HERMES_FILE_LINK_INFORMATION:
    case HERMES_FILE_LINK_INFORMATION_BYPASS_ACCESS_CHECK:
    case HERMES_FILE_LINK_INFORMATION_EX:
    case HERMES_FILE_LINK_INFORMATION_EX_BYPASS_ACCESS_CHECK:
        return 1;
    default:
        return 0;
    }
}

#endif
