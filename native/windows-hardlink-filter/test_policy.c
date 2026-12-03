#include <stdio.h>
#include "hardlink_policy.h"

int main(void)
{
    unsigned int informationClass;

    for (informationClass = 0; informationClass <= 255; ++informationClass) {
        int shouldBlock = informationClass == 11u || informationClass == 57u ||
                          informationClass == 72u || informationClass == 73u;
        if (HermesBlocksFileInformation(informationClass) != shouldBlock) {
            fprintf(stderr, "Unexpected decision for information class %u\n", informationClass);
            return 1;
        }
    }
    puts("MINIFILTER_POLICY_CLASSES=PASS");
    return 0;
}
