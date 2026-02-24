# NFC Player

Small utilities and a daemon to trigger Mopidy playback from NFC tags.

## Components

- `spotify_daemon` — background service that watches for NFC tags and triggers Mopidy via HTTP RPC.
- `util/read_full_tag` — reads a presented tag and prints a hex dump (Type 2 and MIFARE Classic supported).
- `util/tlv_extract` — extracts the first NDEF URI from a TLV-wrapped memory dump.
- `util/mifare_check` — tag diagnostics (UID/ATQA/SAK and additional probes).

## Requirements

- libnfc (development headers)
- libcurl (development headers)
- pkg-config, gcc, make

On Debian/Ubuntu:

```sh
sudo apt update
sudo apt install build-essential pkg-config libnfc-dev libcurl4-openssl-dev
```

## Build

Build the daemon from the repository root:

```sh
make
```

Build utilities from the `util/` directory:

```sh
cd util
make
```

## Installation

### Install the daemon binary

The root `Makefile` installs the daemon to `/usr/local/bin/spotify_daemon`:

```sh
sudo make install
```

### Install and enable systemd service (optional)

A sample unit file is provided at `conf/spotify_daemon.service`.

```sh
sudo cp conf/spotify_daemon.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now spotify_daemon.service
```

If your system user isn’t `pi`, edit `User=` / `Group=` in the unit file.

### Install utilities (optional)

Utilities are not installed by default. After building them, you can copy
them into your `$PATH`:

```sh
cd util
make
sudo install -m 0755 tlv_extract read_full_tag mifare_check /usr/local/bin/
```

If you run the daemon as a non-root user, ensure that user has permission to
access the NFC reader device (this is typically handled via udev rules/group
membership on your distro).

## Usage

Run the daemon (requires Mopidy reachable at `http://localhost:6680/mopidy/rpc`):

```sh
./spotify_daemon
```

## Utilities (exploring tags)

The utilities in `util/` let you explore tags and debug issues when a tag is
not recognized.

### `read_full_tag`

- Waits for a presented tag.
- Probes whether it is Type‑2 (NTAG/NT3 family) or MIFARE Classic.
- Reads pages/blocks (tries a list of common keys for Classic).
- Prints diagnostics to stderr and a continuous hex dump of tag memory to stdout.

### `tlv_extract`

- Parses a memory dump (binary or continuous hex).
- Scans TLV entries for an NDEF TLV (0x03), validates the NDEF message, and extracts the first WKT `U` (URI) record.
- Accepts hex on stdin with `-x`.

### `mifare_check`

- Quick diagnostics: prints UID/ATQA/SAK and tries CC/GET_VERSION where appropriate.

### Common workflows

Capture a tag memory image and immediately extract an NDEF URI:

```sh
./util/read_full_tag | ./util/tlv_extract -x
```

Save a dump for offline analysis:

```sh
./util/read_full_tag > /tmp/tag.hex   # hex on stdout
./util/tlv_extract -x < /tmp/tag.hex  # extract URI from saved dump
```

## Writing tags (so the daemon recognizes them)

The daemon reads the tag’s NDEF data and expects to find an NDEF **URI record**
(Well Known Type `U`). It then converts Spotify **web URLs** into Mopidy URIs.

### What to write

Write a single NDEF URI record containing one of these Spotify URL forms:

- `https://open.spotify.com/track/<id>`
- `https://open.spotify.com/playlist/<id>`
- `https://open.spotify.com/album/<id>`

The daemon looks for `/track/`, `/playlist/`, or `/album/` in the URL and turns it into:

- `spotify:track:<id>`
- `spotify:playlist:<id>`
- `spotify:album:<id>`

If you write a **Text** record (instead of a URI record), or a URL that doesn’t match
those patterns, the daemon won’t start playback.

### Recommended tag types

- Best choice: **Type‑2 tags** (NTAG213/215/216, Ultralight, etc.)
  - Most phone apps can format and write these as NDEF out of the box.

- Supported but trickier: **MIFARE Classic 1K**
  - Reading requires authentication; this project tries a fixed list of common keys.
  - The card must be NDEF-formatted (NDEF TLV type `0x03`).

### How to write in practice

1. Use an NFC writer app that can write an **NDEF URI** record.
2. Choose “URL/URI” (not “Text”) and paste the Spotify web URL.
3. Write the tag.
4. Verify:

```sh
./util/read_full_tag | ./util/tlv_extract -x
```

### Common pitfalls

- The tag contains multiple NDEF records and the **first URI is not Spotify** (the extractor returns the first URI it finds).
- The tag is **locked** or uses keys not in the known key list (Classic).
- The tag is not NDEF formatted (no NDEF TLV found).

## Attribution

This project is based on ideas and code from existing NFC projects/libraries:

- https://github.com/nfc-tools/libnfc/
- https://github.com/NXPNFCLinux/linux_libnfc-nci

## License

MIT — see `LICENSE`. Built using AI :robot:
