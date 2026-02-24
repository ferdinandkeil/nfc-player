/* Minimal bt_types.h for ndef_utils build */
#ifndef BT_TYPES_H
#define BT_TYPES_H

#include <stdint.h>

typedef uint8_t  UINT8;
typedef uint16_t UINT16;
typedef uint32_t UINT32;
typedef int32_t  INT32;
typedef uint8_t  BOOLEAN;

#define TRUE  1
#define FALSE 0

typedef UINT8 BD_ADDR[6];
typedef UINT8 DEV_CLASS[3];

/* Endian helpers used by ndef_utils.c */
#define BE_STREAM_TO_UINT32(u32, p) \
	do { (u32) = ((UINT32)(p)[0] << 24) | ((UINT32)(p)[1] << 16) | ((UINT32)(p)[2] << 8) | ((UINT32)(p)[3]); (p) += 4; } while (0)

#define UINT32_TO_BE_STREAM(p, u32) \
	do { (p)[0] = (UINT8)(((u32) >> 24) & 0xFF); (p)[1] = (UINT8)(((u32) >> 16) & 0xFF); (p)[2] = (UINT8)(((u32) >> 8) & 0xFF); (p)[3] = (UINT8)((u32) & 0xFF); } while (0)

#endif /* BT_TYPES_H */
