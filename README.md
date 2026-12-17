# PStory — Asset & Cryptography Documentation

PStory is a heavily customized PokeTibia (an OTClient-based Pokémon MMO). As of **15/12/2026** (build `2026082113`, sequence 79), the updater publishes **7,210 asset paths** — 7,209 unique objects, 873,144,677 B — plus 22 bootstrap files inside the installer package.

## 1. The Assets

| Extension | Count | Content |
|-----------|------:|---------|
| `.png` | 6,320 | Images (UI, icons, portraits, pokédex, moves) |
| `.svg` | 341 | Vector UI icons |
| `.otui` | 167 | UI stylesheets |
| `.frag` | 73 | GLSL fragment shaders |
| `.otml` | 71 | OTML markup |
| `.spr` | 71 | Sprite parts (`Tibia_part1.spr` … `Tibia_part71.spr`) — 1,156,218 sprites in `OTZ3` zstd containers |
| `.ogg` | 62 | Audio |
| `.json` | 46 | Data and configuration |
| `.otfont` | 36 | Font configs |
| `.txt` | 9 | Text |
| `.otpe` | 7 | Per-effect particle configs |
| `.ttf` | 4 | Fonts |
| `.otmm` | 1 | Minimap |
| `.dat` | 1 | Object definitions (`data/things/854/Tibia.dat`) — 8.54 v1, 12,150,298 B |
| `.otfi` | 1 | DatSpr feature declaration (`Tibia.otfi`) |
| **Total** | **7,210** | |

The build is described by `installer/base.json` (`releaseId`, `sequence`, `contentRevision`, `manifestSha256`, package URL). The 68,197,063 B package `943f899a…9085a.zip` holds `pstory_client.exe`, `data.zip` (751,830 B, 22 bootstrap files) and `updater-bootstrap/manifest.json` (2,224,679 B, sha256 `6aebc15f…`). The manifest lists 7,210 paths with sha256 and size; each object is fetched from `client-updates/objects/sha256/<aa>/<sha256>` and verified against its own hash.

## 2. Encryption

Every non-trivial asset is an `ENC3` container: 7,199 of the 7,210 manifest objects and all 22 files inside `data.zip` (**7,221** in total). There is no filename marker — the loader checks the first four bytes for the `ENC3` magic; the 11 plaintext objects (9 license texts and 2 empty `.otui` files) pass through untouched. The 71 sprite parts are `ENC3` outside and zstd-compressed `OTZ3` inside (§4).

## 3. What Cryptography Does PStory Use?

**Algorithm:** AES-128 in GCM's GCTR mode (keystream only, counter starting at `IV‖0x00000002`) over `zlib`-compressed plaintext. A per-file salt is run through **Salsa20/20** keyed with `table ‖ "PStory"` to derive a 16-byte AES key and a 12-byte IV. No authentication tag is stored, so the data cipher is equivalent to AES-CTR with `IV‖0x00000002`.

Container format:

```
+0x00  4   "ENC3"
+0x04  4   decompressed size, u32 LE
+0x08  N   ciphertext, N = size - 0x24
-0x1c  16  key salt
-0x0c  12  IV salt
```

Minimum size `0x24`. Two 64-byte `.rdata` tables, XOR-mixed at runtime:

```
DATA_A = c9d56f5084acce0fcc73e4c19b418eac9c23e8748cd258f8
         9e13af45e051ca5157ab0860c404830a3492fa4e55ad715a
         cbbfa1810a3229caf55dd1ac09fcfcf1
DATA_B = e8f4d794a27e9ee095f328a9ce1a5d51acc75e639ba7afcf
         dc335d3b12770fd1daa7cf86ab802f6dba21dd3777bc0f79
         851101e1002c8329f738f16c50f83dba

T_A[i] = ((i*0x3D + 0xA7) & 0xFF) ^ (((i*0x17) >> 1) & 0xFF) ^ DATA_A[i]
T_B[i] = ((i*0x3D - 0x06) & 0xFF) ^ (((i*0x17) >> 1) & 0xFF) ^ DATA_B[i]
```

Fold `T ‖ "PStory"` (70 bytes) into a 32-byte Salsa20 key and an 8-byte nonce:

```
for i, ch in enumerate(T + b"PStory"):
    key[i & 0x1F]   = rol8(ch ^ key[i & 0x1F], 3)
    nonce[i & 0x07] = rol8(ch ^ nonce[i & 0x07], 5)
```

Salsa20/20(key, nonce) encrypts the 16-byte key salt to produce the AES key and the 12-byte IV salt to produce the IV. Decryption is AES-CTR (`nonce=IV`, `initial_value=2`) then zlib-inflate; the inflated length must equal the declared size.

`enc3.py` implements this; `pstorydecrypt.py [out_dir]` downloads the live build (cache in `./cache/`) and writes the decrypted tree. Requires `pycryptodome` (plus `zstandard` for §4).

## 4. The `.spr` Sprite Parts

71 files (`Tibia_part1.spr` … `Tibia_part71.spr`, `data/things/parts/`), format `PSTORY-SPR-PARTS-ZSTD-V3`: **1,156,218 sprites**, 16,384 per part except the last (9,338). Each file is an `ENC3` container whose plaintext is an `OTZ3` container of zstd blocks:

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

`Tibia.parts.json` lists the 71 parts (`sha256` of the decrypted `OTZ3` blob, `count`, `startSpriteId`, `decodedSize`, shared `outputSignature` `0x4B1E2C87`).

The Object Builder archive is one `.spr` in the 8.54 extended layout:

```
.spr:
  u32 signature 0x4B1E2C87
  u32 sprite count             (1,156,218)
  u32 addresses[count]         -- absolute offset of each sprite
  per sprite: 3-byte transparent colour 0x00 0x00 0x00, u16 data length, RLE pixels
```

2,193,919,256 B; 82 slots are empty (offset 0). It is a reconstruction, not a shipped file.

## 5. `Tibia.dat` — Object Definitions

OTClient 8.54 v1 (signature `0x4B1E2CAA`), 12,150,298 B, encrypted with the standard scheme (§3). `Tibia.otfi` declares `extended`, `transparency`, `frame-durations` and `frame-groups`.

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

The four header fields are **max ids, not counts**: items start at 100, so the item block holds `declared[0] − 99` records. Totals: **69,518 records** (57,729 items, 6,801 outfits, 4,540 effects, 448 missiles); 3,843 records reference no art — 2,664 items, 1,128 outfits, 51 effects, all sprite ids `0`.

## 6. ObjectBuilder Conversion

`buildob.py` (`python buildob.py [decrypted_dir] [out_dir]`) writes `Tibia.dat`, `Tibia.spr` and `Tibia.otfi`; `things.otfi` is the same file under the loader's alternate spelling.

Stock Object Builder 0.6.0 rejects the native `.dat`:

- **Flag `0x67`** is not in `MetadataFlags4` → `Unknown flag. flag=0x67, previous=0x19, category=Item, id=102`. It carries no payload, is always the last flag before `0xFF` (17,093 of 57,729 items), and the client's own parser has no case for it either, so dropping it is lossless.
- **Five placeholder effects exceed OB's 4,096-sprite ceiling** (the client's is 16,384): 2594, 2929, 4251, 4484, 4491.

The normalised `.dat` drops `0x67` and clamps those effects: 12,150,298 → 12,102,601 B (−47,697), **69,513 records byte-identical, 5 clamped**:

```
effect 2594: frames 93 -> 40  (9,300 -> 4,000 sprites)
effect 2929: frames 16 -> 14  (4,608 -> 4,032)
effect 4251: frames 40 -> 33  (4,840 -> 3,993)
effect 4484: frames 21 -> 18  (4,725 -> 4,050)
effect 4491: frames 34 -> 33  (4,114 -> 3,993)
```

`ob_sim.py` reproduces OB's loader and reports `OK 12,102,601 bytes consumed, 0 left over`, 69,518 thing types. OB needs `extended`, `transparency`, `improved animations` and `frame groups` enabled — the shipped `Tibia.otfi` turns them on; without it OB assumes 3-byte pixels. The normalised dat is for the editor only — never feed it back to the client.
