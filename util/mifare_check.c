#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <nfc/nfc.h>
#include "mifare.h"

// common keys to try (6-byte each)
static uint8_t keys[] = {
    0xff,0xff,0xff,0xff,0xff,0xff,
    0xd3,0xf7,0xd3,0xf7,0xd3,0xf7,
    0xa0,0xa1,0xa2,0xa3,0xa4,0xa5,
    0xb0,0xb1,0xb2,0xb3,0xb4,0xb5,
    0x4d,0x3a,0x99,0xc3,0x51,0xdd,
    0x1a,0x98,0x2c,0x7e,0x45,0x9a,
    0xaa,0xbb,0xcc,0xdd,0xee,0xff,
    0x00,0x00,0x00,0x00,0x00,0x00,
    0xab,0xcd,0xef,0x12,0x34,0x56
};
static size_t num_keys = sizeof(keys) / 6;

typedef union {
    uint8_t abtRaw[12];
    struct {
        uint8_t amt;
        uint8_t addr;
        uint8_t key[6];
        uint8_t uid[4];
    } auth;
    struct {
        uint8_t cmd;
        uint8_t block;
        uint8_t data[16];
    } read;
} mifare_param_auth;

int main(void)
{
    nfc_context *ctx;
    nfc_init(&ctx);
    if (!ctx) {
        fprintf(stderr, "nfc_init failed\n");
        return 2;
    }
    nfc_device *pnd = nfc_open(ctx, NULL);
    if (!pnd) {
        fprintf(stderr, "Unable to open NFC device\n");
        nfc_exit(ctx);
        return 3;
    }
    if (nfc_initiator_init(pnd) < 0) {
        fprintf(stderr, "nfc_initiator_init failed\n");
        nfc_close(pnd); nfc_exit(ctx); return 4;
    }

    printf("Present a tag to check (waiting)...\n");
    nfc_modulation nm = {.nmt = NMT_ISO14443A, .nbr = NBR_106};
    nfc_target nt;
    if (nfc_initiator_select_passive_target(pnd, nm, NULL, 0, &nt) <= 0) {
        fprintf(stderr, "No tag detected\n");
        nfc_close(pnd); nfc_exit(ctx); return 5;
    }

    /* Diagnostics: print ATQA, SAK, UID and related info */
    char uidstr[64] = {0};
    for (size_t i = 0; i < nt.nti.nai.szUidLen; i++) sprintf(uidstr + strlen(uidstr), "%02x", nt.nti.nai.abtUid[i]);
    printf("Tag UID: %s\n", uidstr);
    printf("UID len: %u\n", (unsigned)nt.nti.nai.szUidLen);
    printf("ATQA: %02x %02x\n", nt.nti.nai.abtAtqa[0], nt.nti.nai.abtAtqa[1]);
    printf("SAK: %02x\n", nt.nti.nai.btSak);
    fflush(stdout);

    // try to authenticate block 1 (sector 0 data block) with known keys
    int detected = 0;
    uint8_t uid4[4] = {0};
    size_t uidlen = nt.nti.nai.szUidLen;
    if (uidlen >= 4) memcpy(uid4, nt.nti.nai.abtUid + (uidlen - 4), 4);
    else memcpy(uid4, nt.nti.nai.abtUid, uidlen);

    for (size_t ki = 0; ki < num_keys && !detected; ki++) {
        mifare_param_auth mp;
        mp.auth.amt = 0x60; // auth A
        mp.auth.addr = 1; // attempt block 1
        memcpy(mp.auth.key, keys + (ki * 6), 6);
        memcpy(mp.auth.uid, uid4, 4);

        int r = nfc_initiator_transceive_bytes(pnd, mp.abtRaw, 12, NULL, 0, 500);
        if (r >= 0) {
            // try read
            uint8_t readcmd[2] = {0x30, 1};
            uint8_t resp[16];
            int rr = nfc_initiator_transceive_bytes(pnd, readcmd, 2, resp, sizeof(resp), 500);
            if (rr >= 0) {
                printf("Authenticated with key index %zu; read succeeded.\n", ki);
                detected = 1;
                break;
            }
        }
        // reselect to keep tag active
        nfc_initiator_select_passive_target(pnd, nm, NULL, 0, &nt);
    }

    if (detected) {
        printf("Result: Tag is MIFARE Classic (or compatible).\n");
    } else {
        /* Try Type 2 detection by reading CC at page 3 */
        uint8_t read3[2] = {0x30, 0x03};
        uint8_t cc[16];
        int rc = 0;
        /* Try a few times in case of transient comms */
        for (int attempt = 0; attempt < 3; attempt++) {
            rc = nfc_initiator_transceive_bytes(pnd, read3, 2, cc, sizeof(cc), 1000);
            if (rc >= 0) break;
            nfc_initiator_select_passive_target(pnd, nm, NULL, 0, &nt);
        }
        printf("Read CC page attempt returned %d bytes\n", rc);
        if (rc > 0) {
            printf("CC bytes: ");
            for (int i = 0; i < rc; i++) printf("%02x ", cc[i]);
            printf("\n");
        }

        if (rc >= 4 && cc[0] == 0xE1) {
            printf("Capability Container indicates Type 2 (NDEF-capable)\n");

            /* Attempt GET_VERSION to identify NTAG family */
            uint8_t gv = 0x60;
            uint8_t ver_resp[16];
            int vr = 0;
            for (int attempt = 0; attempt < 3; attempt++) {
                vr = nfc_initiator_transceive_bytes(pnd, &gv, 1, ver_resp, sizeof(ver_resp), 1000);
                if (vr >= 0) break;
                nfc_initiator_select_passive_target(pnd, nm, NULL, 0, &nt);
            }
            printf("GET_VERSION returned %d bytes\n", vr);
            if (vr > 0) {
                printf("GET_VERSION bytes: ");
                for (int i = 0; i < vr; i++) printf("%02x ", ver_resp[i]);
                printf("\n");
            }

            if (vr >= 4) {
                /* Primitive mapping: use product version byte to identify NTAG21x */
                unsigned char prod = ver_resp[3];
                const char *model = NULL;
                if (prod == 0x02) model = "NTAG213";
                else if (prod == 0x03) model = "NTAG215";
                else if (prod == 0x04) model = "NTAG216";
                if (model) printf("Detected model: %s\n", model);
                else printf("GET_VERSION indicates NTAG family (unknown model)\n");
            } else {
                printf("GET_VERSION not supported or failed sufficiently; tag is Type 2 but model unknown\n");
            }
        } else {
            printf("Result: Tag is NOT MIFARE Classic; CC read didn't indicate Type 2\n");
        }
    }

    nfc_close(pnd);
    nfc_exit(ctx);
    return detected ? 0 : 1;
}
