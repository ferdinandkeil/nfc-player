#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "nfc_lib.h"

int main(void)
{
    unsigned char *buf = NULL;
    size_t len = 0;
    char *uid_hex = NULL;
    int is_type2 = -1;

    int rc = nfc_read_tag_image(&buf, &len, &uid_hex, &is_type2);
    if (rc != 0) {
        fprintf(stderr, "nfc_read_tag_image failed: code=%d message=%s\n", rc, nfc_status_str(rc));
        return 1;
    }

    fprintf(stderr, "UID=%s type=%s len=%zu\n",
        uid_hex ? uid_hex : "(unknown)", is_type2 ? "Type2" : "MIFARE_Classic_1K", len);

    /* Print raw hex to stdout */
    for (size_t i = 0; i < len; i++) printf("%02x", buf[i]);
    printf("\n");

    free(buf);
    free(uid_hex);
    return 0;
}
