A **Type 2 Tag** (like the NTAG213, 215, or 216) is significantly simpler than a MIFARE Classic because it doesn't have the "Sector" and "Key" complexity. It uses a flat memory structure of **4-byte pages**.

While the TLV logic remains the same, the **layout** is much more rigid.

---

### 1. The Standard Memory Map

On a Type 2 Tag, the NDEF data almost always starts at **Byte 0 of Page 4**. The first three pages are reserved for hardware and configuration.

| Page | Byte 0 | Byte 1 | Byte 2 | Byte 3 | Purpose |
| --- | --- | --- | --- | --- | --- |
| **0** | `UID0` | `UID1` | `UID2` | `BCC0` | Serial Number (Read-only) |
| **1** | `UID3` | `UID4` | `UID5` | `UID6` | Serial Number (Read-only) |
| **2** | `BCC1` | `Internal` | `Lock0` | `Lock1` | Static Lock Bytes |
| **3** | `E1` | `10` | `12` | `00` | **Capability Container (CC)** |
| **4** | **`03`** | **`LL`** | `...` | `...` | **Start of NDEF TLV** |

### 2. The Capability Container (Page 3)

In MIFARE Classic, the **MAD** tells the reader where to go. In Type 2, the **Capability Container (CC)** performs this role.

* It is always located at **Page 3**.
* It defines the version of the NFC spec, the available memory size, and read/write access.
* If the CC is missing or corrupted, a phone will not even look for a TLV on Page 4.

### 3. Key Differences from MIFARE Classic

If you are moving from MIFARE Classic to Type 2, here are the "gotchas":

* **No Sector Trailers:** There are no "hidden" blocks for keys every 4 blocks. The memory is a continuous "ribbon." You don't have to worry about jumping over trailers.
* **Page Alignment:** While the TLV can start at any byte in Page 4, it is almost universally placed at **Byte 0** for simplicity.
* **Lock Bytes:** Type 2 tags have physical "Lock Bytes" (usually in Page 2 and near the end of the user memory). If you accidentally write your TLV over these, you might permanently lock your tag.

### 4. Can you concatenate here too?

**Yes.** Just like the MIFARE Classic, you can chain multiple TLVs. On a Type 2 tag, it is very common to see:

1. **NDEF Message TLV** (`03`)
2. **Terminator TLV** (`FE`)
3. **Empty space** (usually `00` padding until the end of the memory)

### 5. The "Short" vs. "Three-byte" Length

Because Type 2 tags (like NTAG216) can have more than 255 bytes of memory, the TLV `Length` field can change:

* **Short format:** If the message is **< 255 bytes**, use 1 byte for length: `03 [LL] [Payload]`.
* **Long format:** If the message is **≥ 255 bytes**, use 3 bytes for length: `03 [FF] [LL LL] [Payload]`.

---

**Summary:** For a Type 2 tag, **Page 4** is your starting line. You don't need to check a directory index like you do with MIFARE Classic; you just check the Capability Container on Page 3 and start your TLV immediately after.

Are you planning to write a large file (like a vCard) that might exceed the 255-byte "Short" length limit? I can show you how to format that 3-byte length header if so.