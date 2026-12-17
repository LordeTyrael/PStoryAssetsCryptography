import zlib

from Crypto.Cipher import AES, Salsa20

DATA_A = bytes.fromhex(
    "c9d56f5084acce0fcc73e4c19b418eac9c23e8748cd258f8"
    "9e13af45e051ca5157ab0860c404830a3492fa4e55ad715a"
    "cbbfa1810a3229caf55dd1ac09fcfcf1"
)
DATA_B = bytes.fromhex(
    "e8f4d794a27e9ee095f328a9ce1a5d51acc75e639ba7afcfd"
    "c335d3b12770fd1daa7cf86ab802f6dba21dd3777bc0f798"
    "51101e1002c8329f738f16c50f83dba"
)


def _rol8(v, n):
    return ((v << n) | (v >> (8 - n))) & 0xFF


def _table(src, sub):
    return bytes(
        (((i * 0x3D + sub) & 0xFF) ^ (((i * 0x17) >> 1) & 0xFF) ^ src[i]) & 0xFF
        for i in range(64)
    )


TABLE_A = _table(DATA_A, -0x59)   # 0xA7
TABLE_B = _table(DATA_B, -0x06)


def _kdf(table, salt):
    key = bytearray(32)
    nonce = bytearray(8)
    for i, ch in enumerate(table + b"PStory"):
        key[i & 0x1F] = _rol8(ch ^ key[i & 0x1F], 3)
        nonce[i & 0x07] = _rol8(ch ^ nonce[i & 0x07], 5)
    return Salsa20.new(key=bytes(key), nonce=bytes(nonce)).encrypt(salt)


def decrypt_blob(blob):
    if blob[:4] != b"ENC3":
        raise ValueError("not an ENC3 container")
    expected = int.from_bytes(blob[4:8], "little")
    ct = blob[8:-0x1C]
    key = _kdf(TABLE_A, blob[-0x1C:-0x0C])
    iv = _kdf(TABLE_B, blob[-0x0C:])
    plain = AES.new(key, AES.MODE_CTR, nonce=iv, initial_value=2).decrypt(ct)
    data = zlib.decompress(plain)
    if len(data) != expected:
        raise ValueError("size mismatch: expected %d, got %d" % (expected, len(data)))
    return data
