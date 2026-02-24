CC := gcc
PKG_CFLAGS := $(shell pkg-config --cflags libnfc libcurl 2>/dev/null)
PKG_LIBS   := $(shell pkg-config --libs libnfc libcurl 2>/dev/null)

CFLAGS := -Wall -Wextra -O2 $(PKG_CFLAGS) -I..
LDFLAGS := $(PKG_LIBS)

UTILS := tlv_extract read_full_tag mifare_check

.PHONY: all clean

all: $(UTILS)

tlv_extract: tlv_extract.c ../ndef_utils.c ../nfc_lib.c
	$(CC) $(CFLAGS) tlv_extract.c ../ndef_utils.c ../nfc_lib.c -o $@ $(LDFLAGS)

read_full_tag: read_full_tag.c ../ndef_utils.c ../nfc_lib.c
	$(CC) $(CFLAGS) read_full_tag.c ../ndef_utils.c ../nfc_lib.c -o $@ $(LDFLAGS)

mifare_check: mifare_check.c ../ndef_utils.c ../nfc_lib.c
	$(CC) $(CFLAGS) mifare_check.c ../ndef_utils.c ../nfc_lib.c -o $@ $(LDFLAGS)

clean:
	rm -f $(UTILS)
