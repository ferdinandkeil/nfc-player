CC := gcc
PKG_CFLAGS := $(shell pkg-config --cflags libnfc libcurl 2>/dev/null)
PKG_LIBS   := $(shell pkg-config --libs libnfc libcurl 2>/dev/null)

CFLAGS := -Wall -Wextra -O2 $(PKG_CFLAGS)
LDFLAGS := $(PKG_LIBS)

# Build only the Spotify daemon at repository root
SRCS := spotify_nfc_daemon.c ndef_utils.c nfc_lib.c
OBJS := $(SRCS:.c=.o)
TARGET := spotify_daemon

.PHONY: all clean install check-deps

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $^ -o $@ $(LDFLAGS)

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJS) $(TARGET)

install: all
	install -m 0755 $(TARGET) /usr/local/bin/$(TARGET)

check-deps:
	@sh -c '\
if [ -z "$(PKG_LIBS)" ]; then \
	echo "Warning: pkg-config did not return libs for libnfc/libcurl. You may need to install them or set LDFLAGS/CFLAGS manually (e.g. -lnfc -lcurl)."; \
else \
	echo "Using pkg-config flags: $(PKG_LIBS)"; \
fi'
