# PStory: Asset & Cryptography Documentation

PStory is a heavily customized PokeTibia (an OTClient-based Pokémon MMO). As of **19/12/2026** (build `2026082117`, sequence 83), the updater publishes **7,314 asset paths**: 7,314 unique objects, 871,737,025 B, plus 22 bootstrap files inside the installer package.

## 1. The Assets

| Extension | Count | Content |
|-----------|------:|---------|
| `.png` | 6,426 | Images (UI, icons, portraits, pokédex, moves) |
| `.svg` | 342 | Vector UI icons |
| `.otui` | 168 | UI stylesheets |
| `.frag` | 73 | GLSL fragment shaders |
| `.otml` | 71 | OTML markup |
| `.spr` | 65 | Sprite parts (`Tibia_part1.spr` … `Tibia_part65.spr`), `OTZ3` zstd containers |
| `.ogg` | 62 | Audio |
| `.json` | 47 | Data and configuration |
| `.otfont` | 36 | Font configs |
| `.txt` | 9 | Text (licenses, plaintext) |
| `.otpe` | 7 | Per-effect particle configs |
| `.ttf` | 4 | Fonts |
| `.bin` | 1 | ENC4 key store (`data/enc4/local.bin`) |
| `.otmm` | 1 | Minimap |
| `.dat` | 1 | Object definitions (`data/things/854/Tibia.dat`): 8.54 v1, 12,530,803 B |
| `.otfi` | 1 | DatSpr feature declaration (`Tibia.otfi`) |
| **Total** | **7,314** | |

The build is described by `installer/base.json` (`releaseId`, `sequence`, `contentRevision`, `manifestSha256`, package URL). The 56,399,218 B package `b63023e6…f2adc.zip` holds `pstory_client.exe` (42,027,520 B), `data.zip` (1,102,967 B, 23 entries) and `updater-bootstrap/manifest.json` (2,257,201 B, sha256 `24210505…922bc`). The manifest lists 7,314 paths with sha256 and size; each object is fetched from `client-updates/objects/sha256/<aa>/<sha256>` and verified against its own hash.

## 2. Encryption

Every non-trivial asset is an **`ENC4`** container: 7,304 of the 7,314 manifest objects and 22 of the 23 entries inside `data.zip`. The other manifest objects are the `K4L1` key store (`data/enc4/local.bin`) and the 9 plaintext license texts; inside `data.zip` the extra entry is `local.bin` itself. There is no filename marker: the loader checks the first four bytes for the `ENC4` magic. The 65 sprite parts are `ENC4` outside and zstd-compressed `OTZ3` inside (§4).

## 3. Cryptography

**Algorithm:** AES-256-GCM with a 12-byte IV, authenticated (16-byte tag, AAD = first 25 bytes) over `zlib`-compressed plaintext. The 32-byte key is looked up by a 16-byte key id in the `K4L1` key store.

ENC4 container:

```
+0x00  4   "ENC4"
+0x04  4   decompressed size, u32 LE
+0x08  1   version, 1
+0x09  16  key id
+0x19  12  IV (GCM nonce)
+0x25  N   ciphertext, N = size - 53
-end   16  GCM tag
```

AAD is bytes `0x00..0x18` (magic, size, version, key id). Minimum size `53`.

Key store `data/enc4/local.bin` (`K4L1`):

```
+0x00  4   "K4L1"
+0x04  1   version, 1
+0x05  4   store id, u32 LE = 0x78C38F45
+0x09  12  IV
+0x15  M   ciphertext, M = size - 37
-end   16  GCM tag
```

AAD is the 9-byte header. It is sealed with a hardcoded 32-byte key from `.rdata`:

```
LOCAL_KEY = 05f714c971b7e96efef7e1e62a91101e
            63c9a8b35cd04839d3029a170f2c1c65
```

The plaintext is `M / 48` records of 48 bytes: **16-byte key id + 32-byte AES-256 key**. Build `2026082117` has 7,304 records, one per ENC4 object.

Decrypt: open `local.bin` to `{key id: key}`, then for each ENC4 blob run `AES-256-GCM(key, nonce=IV, AAD=blob[:25]).decrypt_and_verify(blob[37:-16], blob[-16:])` and zlib-inflate; the inflated length must equal the declared size.

`enc4.py` implements this (`keys_from_local(blob)`, `decrypt_blob(blob, keys)`); `pstorydecrypt.py [out_dir]` downloads the live build (cache in `./cache/`) and writes the decrypted tree. Requires `pycryptodome` (plus `zstandard` for §4).

## 4. The `.spr` Sprite Parts

65 files (`Tibia_part1.spr` … `Tibia_part65.spr`, `data/things/parts/`), format `PSTORY-SPR-PARTS-ZSTD-V3`: **1,061,337 sprites**, 16,384 per part except the last (12,761). Each file is an `ENC4` container whose plaintext is an `OTZ3` container of zstd blocks:

```
+0x00  "OTZ3"
+0x04  u32 inner signature 0x4B1E2C87
+0x08  u32 sprite count
+0x0C  u32 first sprite id        ((index-1)*16384 + 1)
+0x10  u32 total decoded size     (= stream + 16)
+0x14  u32 block0 decoded
+0x18  u32 block0 compressed
+0x1C  block0 zstd data
       then per block: u32 decoded, u32 compressed, zstd data
```

The concatenated blocks are `count × (u16 size + size bytes)`; each payload is `u8 flag (always 0x01) + RLE`: alternating `u16 transparent_run, u16 coloured_run`, then `coloured_run × [R, G, B, A]`. Pixels past the last run up to 1,024 are transparent.

`Tibia.parts.json` lists the 65 parts (`sha256` of the decrypted `OTZ3` blob, `count`, `startSpriteId`, `decodedSize`, shared `outputSignature` `0x4B1E2C87`).

The Object Builder archive is one `.spr` in the 8.54 extended layout:

```
.spr:
  u32 signature 0x4B1E2C87
  u32 sprite count             (1,061,337)
  u32 addresses[count]         -- absolute offset of each sprite
  per sprite: 3-byte transparent colour 0x00 0x00 0x00, u16 data length, RLE pixels
```

2,041,319,633 B; 82 slots are empty (offset 0). It is a reconstruction, not a shipped file.

## 5. `Tibia.dat`: Object Definitions

OTClient 8.54 v1 (signature `0x4B1E2CAA`), 12,530,803 B, encrypted with the scheme in §3. `Tibia.otfi` declares `extended`, `transparency`, `frame-durations` and `frame-groups`.

```
+0x00  u32 signature 0x4B1E2CAA
+0x04  u16 max item id, u16 max outfit id, u16 max effect id, u16 max missile id
+0x0C  object records, by category (items, outfits, effects, missiles) to EOF
```

Each record:

```
flags:           u8 flag + payload, until 0xFF
                 MetadataFlags4 0x00..0x20 (+ 0x24, 0x25, 0x27) plus PStory 0x67
frame groups:    outfits only: u8 group count; each group: u8 type, then dimensions
dimensions:      u8 width, u8 height
                 u8 exact_size            -- only if width > 1 or height > 1
                 u8 layers, patternX, patternY, patternZ, frames
frame durations: if frames > 1: u8 mode, i32 loop_count, i8 start_frame,
                 frames × (u32 min, u32 max)
sprites:         width × height × layers × patternX × patternY × patternZ × frames
                 entries, u32 sprite id each
```

The four header fields are **max ids, not counts**: items start at 100, so the item block holds `declared[0] − 99` records. Totals: **72,424 records** (60,434 items, 6,937 outfits, 4,597 effects, 456 missiles); 3,881 records reference no art (2,692 items, 1,138 outfits, 51 effects), all sprite ids `0`.

## 6. ObjectBuilder Conversion

`buildob.py` (`python buildob.py [decrypted_dir] [out_dir]`) writes `Tibia.dat`, `Tibia.spr` and `Tibia.otfi`; `things.otfi` is the same file under the loader's alternate spelling.

Stock Object Builder 0.6.0 rejects the native `.dat`:

- **Flag `0x67`** is not in `MetadataFlags4` → `Unknown flag. flag=0x67, previous=0x19, category=Item, id=102`. It carries no payload, is always the last flag before `0xFF` (17,210 of 60,434 items), and the client's own parser has no case for it either, so dropping it is lossless.
- **Five placeholder effects exceed OB's 4,096-sprite ceiling** (the client's is 16,384): 2594, 2929, 4251, 4484, 4491.

The normalised `.dat` drops `0x67` and clamps those effects: 12,530,803 → 12,482,989 B (−47,814), **72,419 records byte-identical, 5 clamped**:

```
effect 2594: frames 93 -> 40  (9,300 -> 4,000 sprites)
effect 2929: frames 16 -> 14  (4,608 -> 4,032)
effect 4251: frames 40 -> 33  (4,840 -> 3,993)
effect 4484: frames 21 -> 18  (4,725 -> 4,050)
effect 4491: frames 34 -> 33  (4,114 -> 3,993)
```

`obsim.py` reproduces OB's loader and reports `OK 12,482,989 bytes consumed, 0 left over`, 72,424 thing types. OB needs `extended`, `transparency`, `improved animations` and `frame groups` enabled; the shipped `Tibia.otfi` turns them on. Without it OB assumes 3-byte pixels. The normalised dat is for the editor only, never feed it back to the client.
