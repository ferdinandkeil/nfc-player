#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "bt_types.h"
#include "ndef_utils.h"
#include <ctype.h>
#include "nfc_lib.h"

int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "Usage: %s [-x] <binary-tlv-file>\n", argv[0]);
        fprintf(stderr, "  -x    read hex-encoded data from stdin\n");
        return 2;
    }

    unsigned char *buf = NULL;
    size_t buflen = 0;

    int explicit_type2 = -1; /* -1=auto, 0=classic, 1=type2 */
    int argi = 1;
    if (argc > 2 && strcmp(argv[1], "-T") == 0) {
        if (strcmp(argv[2], "type2") == 0 || strcmp(argv[2], "2") == 0) explicit_type2 = 1;
        else explicit_type2 = 0;
        argi = 3;
    }

    if (strcmp(argv[argi], "-x") == 0) {
        /* Read entire stdin as hex text, strip non-hex and convert */
        size_t cap = 1024;
        char *text = malloc(cap);
        if (!text) return 3;
        size_t tlen = 0;
        int ch;
        while ((ch = getchar()) != EOF) {
            if (tlen + 1 >= cap) { cap *= 2; char *n = realloc(text, cap); if (!n) { free(text); return 4; } text = n; }
            text[tlen++] = (char)ch;
        }
        /* parse hex */
        size_t bytes_cap = tlen / 2 + 16;
        buf = malloc(bytes_cap);
        if (!buf) { free(text); return 5; }
        size_t bi = 0;
        int nybble = -1;
        for (size_t i = 0; i < tlen; i++) {
            int v = hexval(text[i]);
            if (v < 0) continue;
            if (nybble < 0) { nybble = v; continue; }
            unsigned char b = (unsigned char)((nybble << 4) | v);
            if (bi + 1 > bytes_cap) { bytes_cap *= 2; unsigned char *n = realloc(buf, bytes_cap); if (!n) { free(buf); free(text); return 6; } buf = n; }
            buf[bi++] = b;
            nybble = -1;
        }
        free(text);
        buflen = bi;
    } else {
        const char *path = argv[1];
        FILE *f = fopen(path, "rb");
        if (!f) { perror("fopen"); return 7; }
        if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return 8; }
        long flen = ftell(f);
        if (flen < 0) { fclose(f); return 9; }
        rewind(f);
        buf = malloc(flen);
        if (!buf) { fclose(f); return 10; }
        if (fread(buf, 1, flen, f) != (size_t)flen) { free(buf); fclose(f); return 11; }
        fclose(f);
        buflen = flen;
    }

    char *uri = NULL;
    int pres;
    if (explicit_type2 != -1) {
        pres = nfc_parse_dump_for_uri(buf, buflen, explicit_type2, &uri);
    } else {
        pres = nfc_parse_mifare_dump_for_uri(buf, buflen, &uri);
    }
    if (pres != 0) {
        fprintf(stderr, "nfc_parse_mifare_dump_for_uri failed: %s (%d)\n", nfc_status_str(pres), pres);
        free(buf);
        return 12;
    }

    printf("Found URI: %s\n", uri);
    free(uri);
    free(buf);
    return 0;
}
