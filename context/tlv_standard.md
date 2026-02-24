
# Type-Length-Value

TLV, defined in NXP application note AN1304 is simple: a TLV stream is composed of blocks, each of which has a 1-byte type, a 1- or 3-byte length, and arbitrary-length value. For an NDEF message, the type is 0x03. The length field is the length of the value field. (For example, a value field of 0x12 34 56 has a length field of 0x03.) For lengths of 0x00 to 0xFE, length is encoded as one byte. For lengths of 0xFF to 0xFFFE, length is encoded as three bytes: 0xFF followed by the length as two bytes (big-endian). The value field is data in the NDEF format.

Other TLV values include 0x00, which is a 1-byte null block with no length or value field; 0xFD, which is a proprietary data block; and 0xFE, which is a terminator with no length or value field. All TLV streams must be terminated with an 0xFE byte.
