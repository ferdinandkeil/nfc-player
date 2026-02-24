#include "nfc_lib.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "bt_types.h"
#include "ndef_utils.h"
#include <nfc/nfc.h>
#include "mifare.h"

// common keys to try (6-byte each)
static uint8_t keys_for_auth[] = {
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
static size_t keys_count = sizeof(keys_for_auth) / 6;

// local raw MIFARE auth frame (12 bytes)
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

/* Parse TLV entries in a stream starting at *pos_inout and locate the next
 * NDEF TLV (0x03). On success returns NFC_OK, sets *ndef_ptr and *ndef_len
 * to point to the TLV value and length, and updates *pos_inout to the byte
 * offset immediately after the TLV value (ready for the next scan). If no
 * more NDEF TLVs are present returns NFC_ERR_NO_TLV. Other NFC_ERR_* codes
 * indicate malformed input or errors.
 */
static int parse_tlv_stream(const unsigned char *stream, size_t stream_len, size_t *pos_inout, const unsigned char **ndef_ptr, size_t *ndef_len)
{
    if (!pos_inout || !ndef_ptr || !ndef_len) return NFC_ERR_INVALID_ARGS;
    size_t pos = *pos_inout;
    if (pos >= stream_len) return NFC_ERR_NO_TLV;

    while (pos < stream_len) {
        unsigned char t = stream[pos++];
        if (t == 0x00) continue; /* NULL TLV (padding) */
        if (t == 0xFE) { *pos_inout = pos; return NFC_ERR_NO_TLV; } /* Terminator TLV */

        if (pos >= stream_len) return NFC_ERR_TLV_MALFORMED; /* malformed */

        unsigned int l = stream[pos++];
        if (l == 0xFF) {
            /* extended length: two bytes big-endian */
            if (pos + 1 >= stream_len) return NFC_ERR_TLV_MALFORMED;
            l = ((unsigned int)stream[pos] << 8) | (unsigned int)stream[pos+1];
            pos += 2;
        }

        if (pos + l > stream_len) return NFC_ERR_TLV_TRUNCATED; /* truncated TLV value */

        if (t == 0x03) {
            *ndef_ptr = stream + pos;
            *ndef_len = l;
            *pos_inout = pos + l; /* position after this TLV's value */
            return NFC_OK;
        }

        pos += l; /* skip this TLV value */
    }

    return NFC_ERR_NO_TLV; /* no NDEF TLV found */
}

/* Validate an NDEF message at ndef_ptr/ndef_len and extract the first WKT 'U'
 * URI record as a malloc'd string into *uri_out. Returns NFC_OK on success or
 * a tlv_parser_status_t error code on failure.
 */
static int extract_uri_from_ndef(const unsigned char *ndef_ptr, size_t ndef_len, char **uri_out)
{
    *uri_out = NULL;
    if (!ndef_ptr || ndef_len == 0) return NFC_ERR_NDEF_VALIDATE;

    tNDEF_STATUS st = NDEF_MsgValidate((UINT8 *)ndef_ptr, (UINT32)ndef_len, TRUE);
    if (st != NDEF_OK) return NFC_ERR_NDEF_VALIDATE;

    INT32 recs = NDEF_MsgGetNumRecs((UINT8 *)ndef_ptr);
    for (INT32 i = 0; i < recs; i++) {
        UINT8 *rec = NDEF_MsgGetRecByIndex((UINT8 *)ndef_ptr, i);
        if (!rec) continue;
        UINT8 tnf = 0; UINT8 type_len = 0;
        UINT8 *type_ptr = NDEF_RecGetType(rec, &tnf, &type_len);
        if (!type_ptr || tnf != NDEF_TNF_WKT || type_len != 1 || type_ptr[0] != 'U') continue;

        UINT32 payload_len = 0; UINT8 *payload = NDEF_RecGetPayload(rec, &payload_len);
        if (!payload || payload_len == 0) continue;
        if (payload_len < 1) continue;

        const char *prefixes[] = {"", "http://www.", "https://www.", "http://", "https://"};
        unsigned char code = payload[0];
        const char *pref = "";
        if (code < (sizeof(prefixes)/sizeof(prefixes[0]))) pref = prefixes[code];
        size_t pref_len = strlen(pref);
        size_t p_len = pref_len + (payload_len - 1) + 1;
        char *uri = malloc(p_len);
        if (!uri) return NFC_ERR_OOM_URI;
        memcpy(uri, pref, pref_len);
        if (payload_len > 1) memcpy(uri + pref_len, payload + 1, payload_len - 1);
        uri[p_len - 1] = '\0';
        *uri_out = uri;
        return NFC_OK;
    }

    return NFC_ERR_NO_URI;
}

/* Helper: parse a MIFARE Classic full dump (1024 bytes) */
static int parse_mifare_classic(const unsigned char *dump, size_t dump_len, char **uri_out)
{
    if (!dump || dump_len < 1024) return NFC_ERR_NOT_FULL_DUMP;
    *uri_out = NULL;
    /* MAD is in sector 0 block 1 & 2 => offsets 16..47 (32 bytes) */
    const unsigned char *mad = dump + 16;

    /* Determine sectors marked as NFC Forum app (entries at mad[2 + 2*i]) */
    int sector_flag[16] = {0};
    int any = 0;
    for (int i = 0; i < 15; i++) {
        size_t idx = 2 + i * 2;
        if (idx + 1 < 32) {
            unsigned char a = mad[idx];
            unsigned char b = mad[idx+1];
            if ((a == 0xE1 && b == 0x03) || (a == 0x03 && b == 0xE1)) {
                sector_flag[i+1] = 1; any = 1;
            }
        }
    }
    if (!any) return NFC_ERR_NO_MAD; /* no MAD mapping for NDEF */

    /* Find first flagged sector (start of NDEF storage) */
    int start_sector = -1;
    for (int s = 1; s < 16; s++) if (sector_flag[s]) { start_sector = s; break; }
    if (start_sector < 0) return NFC_ERR_NO_START_SECTOR;

    /* Build contiguous NDEF stream from flagged sectors, skipping trailer (block 3) */
    unsigned char *stream = malloc(15 * 3 * 16);
    if (!stream) return NFC_ERR_OOM;
    size_t stream_len = 0;
    for (int s = start_sector; s < 16; s++) {
        if (!sector_flag[s]) break;
        int first_block = s * 4;
        for (int b = 0; b < 3; b++) {
            size_t off = (first_block + b) * 16;
            if (off + 16 <= dump_len) {
                memcpy(stream + stream_len, dump + off, 16);
                stream_len += 16;
            } else {
                free(stream);
                return NFC_ERR_TRUNCATED_DUMP; /* truncated dump */
            }
        }
    }
    if (stream_len == 0) { free(stream); return NFC_ERR_EMPTY_STREAM; }

    /* Iterate TLVs using incremental parse_tlv_stream */
    size_t pos = 0;
    while (1) {
        const unsigned char *ndef_ptr = NULL; size_t ndef_len = 0;
        int r = parse_tlv_stream(stream, stream_len, &pos, &ndef_ptr, &ndef_len);
        if (r == NFC_ERR_NO_TLV) { free(stream); return NFC_ERR_NO_TLV; }
        if (r != NFC_OK) { free(stream); return r; }
        int er = extract_uri_from_ndef(ndef_ptr, ndef_len, uri_out);
        if (er == NFC_OK) { free(stream); return NFC_OK; }
        /* else continue scanning for next TLV */
    }
}

/* Helper: parse a Type 2 memory image */
static int parse_type2(const unsigned char *dump, size_t dump_len, char **uri_out)
{
    if (!dump || dump_len < 16) return NFC_ERR_INVALID_ARGS;
    *uri_out = NULL;
    /* Check CC at page 3 offset 12 */
    if (dump[12] != 0xE1) return NFC_ERR_NO_CC;
    const unsigned char *stream = dump + 16;
    size_t stream_len = dump_len - 16;
    if (stream_len == 0) return NFC_ERR_EMPTY_STREAM;

        /* Iterate TLVs using incremental parse_tlv_stream */
        size_t pos = 0;
        while (1) {
            const unsigned char *ndef_ptr = NULL; size_t ndef_len = 0;
            int r = parse_tlv_stream(stream, stream_len, &pos, &ndef_ptr, &ndef_len);
            if (r == NFC_ERR_NO_TLV) return NFC_ERR_NO_TLV;
            if (r != NFC_OK) return r;
            int er = extract_uri_from_ndef(ndef_ptr, ndef_len, uri_out);
            if (er == NFC_OK) return NFC_OK;
            /* else continue scanning for next TLV */
        }
}

/* New explicit API: caller specifies whether the dump is Type2 (is_type2=1)
 * or MIFARE Classic (is_type2=0). */
int nfc_parse_dump_for_uri(const unsigned char *dump, size_t dump_len, int is_type2, char **uri_out)
{
    if (is_type2) return parse_type2(dump, dump_len, uri_out);
    else return parse_mifare_classic(dump, dump_len, uri_out);
}

/* Backwards-compatible wrapper: auto-detect based on dump length (legacy).
 * New callers should use nfc_parse_dump_for_uri with an explicit flag. */
int nfc_parse_mifare_dump_for_uri(const unsigned char *dump, size_t dump_len, char **uri_out)
{
    if (dump_len >= 1024) return parse_mifare_classic(dump, dump_len, uri_out);
    return parse_type2(dump, dump_len, uri_out);
}

/* Read a presented tag and return a memory image suitable for parsing.
 * Allocates *buf_out and *uid_hex_out which the caller must free.
 */
int nfc_read_tag_image(unsigned char **buf_out, size_t *len_out, char **uid_hex_out, int *is_type2_out)
{
    if (!buf_out || !len_out || !uid_hex_out || !is_type2_out) return -1;
    *buf_out = NULL; *len_out = 0; *uid_hex_out = NULL; *is_type2_out = -1;

    nfc_context *ctx;
    nfc_init(&ctx);
    if (!ctx) return -2;
    nfc_device *pnd = nfc_open(ctx, NULL);
    if (!pnd) { nfc_exit(ctx); return -3; }
    if (nfc_initiator_init(pnd) < 0) { nfc_close(pnd); nfc_exit(ctx); return -4; }

    nfc_modulation nm = {.nmt = NMT_ISO14443A, .nbr = NBR_106};
    nfc_target nt;
    if (nfc_initiator_select_passive_target(pnd, nm, NULL, 0, &nt) <= 0) { nfc_close(pnd); nfc_exit(ctx); return -5; }

    /* Build UID hex */
    char uidstr[64] = {0};
    for (size_t i = 0; i < nt.nti.nai.szUidLen; i++) sprintf(uidstr + strlen(uidstr), "%02x", nt.nti.nai.abtUid[i]);
    *uid_hex_out = strdup(uidstr);

    /* Quick probe for Type 2: read CC at page 3 */
    uint8_t probe_cmd[2] = {0x30, 0x03};
    uint8_t probe_cc[16];
    int probe_rc = nfc_initiator_transceive_bytes(pnd, probe_cmd, 2, probe_cc, sizeof(probe_cc), 300);
    if (probe_rc > 0 && probe_cc[0] == 0xE1) {
        size_t mem_bytes = (size_t)probe_cc[2] * 8;
        size_t user_pages = (mem_bytes + 3) / 4;
        size_t total_pages = 4 + user_pages;
        size_t total_bytes_type2 = total_pages * 4;
        unsigned char *buf = malloc(total_bytes_type2);
        if (!buf) { nfc_close(pnd); nfc_exit(ctx); return -6; }
        memset(buf, 0, total_bytes_type2);
        /* place CC at offset 12 */
        if (12 + 16 <= total_bytes_type2) memcpy(buf + 12, probe_cc, 16);
        for (size_t page = 0; page < total_pages; page += 4) {
            uint8_t cmd[2] = {0x30, (uint8_t)page};
            uint8_t resp[16];
            int rr = nfc_initiator_transceive_bytes(pnd, cmd, 2, resp, sizeof(resp), 1000);
            if (rr >= 0) {
                size_t byte_off = page * 4;
                if (byte_off + 16 <= total_bytes_type2) memcpy(buf + byte_off, resp, 16);
            }
        }
        *buf_out = buf; *len_out = total_bytes_type2; *is_type2_out = 1;
        nfc_close(pnd); nfc_exit(ctx);
        return 0;
    }

    /* Fallback: try MIFARE Classic read using known keys */
    const int SECTORS = 16;
    const int BLOCKS_PER_SECTOR = 4;
    const int BLOCK_SIZE = 16;
    size_t total_bytes = SECTORS * BLOCKS_PER_SECTOR * BLOCK_SIZE;
    unsigned char *dump = calloc(1, total_bytes);
    if (!dump) { nfc_close(pnd); nfc_exit(ctx); return -7; }

    uint8_t uid4[4] = {0}; size_t uidlen = nt.nti.nai.szUidLen;
    if (uidlen >= 4) memcpy(uid4, nt.nti.nai.abtUid + (uidlen - 4), 4);
    else memcpy(uid4, nt.nti.nai.abtUid, uidlen);

    int detected_classic = 0;
    for (int sector = 0; sector < SECTORS; sector++) {
        int first_block = sector * BLOCKS_PER_SECTOR;
        int auth_ok = 0;
        mifare_param_auth mp;
        mp.auth.amt = 0x60; mp.auth.addr = (uint8_t)first_block; memcpy(mp.auth.uid, uid4, 4);
        for (size_t ki = 0; ki < keys_count; ki++) {
            memcpy(mp.auth.key, keys_for_auth + (ki * 6), 6);
            int res = nfc_initiator_transceive_bytes(pnd, mp.abtRaw, 12, NULL, 0, 500);
            if (res >= 0) { auth_ok = 1; break; }
            if (nfc_initiator_select_passive_target(pnd, nm, NULL, 0, &nt) <= 0) { free(dump); nfc_close(pnd); nfc_exit(ctx); return -8; }
        }
        if (!auth_ok) continue;
        detected_classic = 1;
        for (int b = 0; b < BLOCKS_PER_SECTOR; b++) {
            uint8_t cmd[2] = {0x30, (uint8_t)(first_block + b)};
            uint8_t resp[16];
            int rr = nfc_initiator_transceive_bytes(pnd, cmd, 2, resp, sizeof(resp), 500);
            if (rr >= 0) memcpy(dump + ((first_block + b) * BLOCK_SIZE), resp, BLOCK_SIZE);
        }
    }

    if (detected_classic) {
        *buf_out = dump; *len_out = total_bytes; *is_type2_out = 0;
        nfc_close(pnd); nfc_exit(ctx);
        return 0;
    }

    free(dump);
    nfc_close(pnd); nfc_exit(ctx);
    return -9; /* not read */
}

const char *nfc_status_str(int status)
{
    switch (status) {
    case NFC_OK: return "OK";
    case NFC_ERR_INVALID_ARGS: return "invalid arguments";
    case NFC_ERR_NOT_FULL_DUMP: return "dump is not a full 1K MIFARE Classic image";
    case NFC_ERR_NO_MAD: return "no MAD mapping for NDEF present";
    case NFC_ERR_NO_START_SECTOR: return "no start sector found in MAD";
    case NFC_ERR_OOM: return "out of memory";
    case NFC_ERR_TRUNCATED_DUMP: return "dump truncated while building stream";
    case NFC_ERR_EMPTY_STREAM: return "constructed NDEF stream is empty";
    case NFC_ERR_NO_TLV: return "no NDEF TLV found in stream";
    case NFC_ERR_NDEF_VALIDATE: return "NDEF validation failed";
    case NFC_ERR_OOM_URI: return "out of memory allocating URI";
    case NFC_ERR_NO_URI: return "no URI record found in NDEF message";
    case NFC_ERR_STREAM_START: return "unexpected stream start byte";
    case NFC_ERR_TLV_MALFORMED: return "malformed TLV (unexpected end)";
    case NFC_ERR_TLV_TRUNCATED: return "TLV value truncated in stream";
    case NFC_ERR_NO_CC: return "missing Capability Container (CC) for Type 2";

    /* NFC reader errors */
    case NFC_ERR_NFC_INVALID_ARGS: return "nfc: invalid arguments";
    case NFC_ERR_NFC_INIT: return "nfc: could not initialize context";
    case NFC_ERR_NFC_OPEN: return "nfc: could not open device";
    case NFC_ERR_NFC_INITIATOR: return "nfc: could not set initiator mode";
    case NFC_ERR_NFC_SELECT: return "nfc: failed to select a passive target";
    case NFC_ERR_NFC_OOM: return "nfc: out of memory";
    case NFC_ERR_NFC_NO_TAG: return "nfc: no tag presented";
    case NFC_ERR_NFC_READ_FAIL: return "nfc: read operation failed";
    case NFC_ERR_NFC_AUTH_FAIL: return "nfc: authentication failed";
    case NFC_ERR_NFC_UNKNOWN: return "nfc: unknown error";
    default: return "unknown error";
    }
}
