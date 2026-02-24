#ifndef TLV_PARSER_H
#define TLV_PARSER_H

#include <stddef.h>
#include <stdint.h>
#include <nfc/nfc.h>

/* Parse a tag memory image and extract the first NDEF URI record.
 *
 * Supported input shapes:
 * - A full MIFARE Classic 1K dump (1024 bytes): MAD-aware parsing is used
 *   to assemble the NDEF stream across sectors and skip sector trailers.
 * - A Type 2 tag memory image (a contiguous read of pages): the
 *   Capability Container is checked at page 3 (offset 12) and the TLV
 *   stream is expected to start at page 4 (offset 16). The function
 *   accepts any contiguous memory image produced by reading Type 2 pages.
 *
 * On success returns NFC_OK (0) and sets *uri_out to a malloc'd string.
 */
typedef enum {
	NFC_OK = 0,
	NFC_ERR_INVALID_ARGS = 1,
	NFC_ERR_NOT_FULL_DUMP = 2,
	NFC_ERR_NO_MAD = 3,
	NFC_ERR_NO_START_SECTOR = 4,
	NFC_ERR_OOM = 5,
	NFC_ERR_TRUNCATED_DUMP = 6,
	NFC_ERR_EMPTY_STREAM = 7,
	NFC_ERR_NO_TLV = 8,
	NFC_ERR_NDEF_VALIDATE = 9,
	NFC_ERR_OOM_URI = 10,
	NFC_ERR_NO_URI = 11,
	NFC_ERR_STREAM_START = 12,
	NFC_ERR_TLV_MALFORMED = 13,
	NFC_ERR_TLV_TRUNCATED = 14,
	NFC_ERR_NO_CC = 15,

    /* NFC reader errors from tlv_read_tag_image */
    NFC_ERR_NFC_INVALID_ARGS = 100,
    NFC_ERR_NFC_INIT = 101,
    NFC_ERR_NFC_OPEN = 102,
    NFC_ERR_NFC_INITIATOR = 103,
    NFC_ERR_NFC_SELECT = 104,
    NFC_ERR_NFC_OOM = 105,
    NFC_ERR_NFC_NO_TAG = 106,
    NFC_ERR_NFC_READ_FAIL = 107,
    NFC_ERR_NFC_AUTH_FAIL = 108,
    NFC_ERR_NFC_UNKNOWN = 109,
} tlv_parser_status_t;

int nfc_parse_mifare_dump_for_uri(const unsigned char *dump, size_t dump_len, char **uri_out);

/* New API: parse a memory image with an explicit type flag.
 * - is_type2: 0 = treat as MIFARE Classic (MAD-aware), 1 = treat as Type 2
 * Returns NFC_OK on success and sets *uri_out (malloc'd). */
int nfc_parse_dump_for_uri(const unsigned char *dump, size_t dump_len, int is_type2, char **uri_out);

/* Read a presented tag and return a memory image suitable for parsing.
 * - On success returns 0 and sets *buf_out (malloc'd) and *len_out and
 *   *uid_hex_out (malloc'd hex string). *is_type2_out is set to 1 for
 *   Type 2 tags or 0 for MIFARE Classic. Caller must free *buf_out and
 *   *uid_hex_out.
 */
int nfc_read_tag_image(unsigned char **buf_out, size_t *len_out, char **uid_hex_out, int *is_type2_out);

/* Return a human readable string for a tlv_parser_status_t value. The
 * returned pointer is owned by the library (statically allocated) and must
 * not be freed by the caller.
 */
const char *nfc_status_str(int status);

#endif /* TLV_PARSER_H */
