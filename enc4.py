import zlib

from Crypto.Cipher import AES

LOCAL_KEY = bytes.fromhex(
    "05f714c971b7e96efef7e1e62a91101e"
    "63c9a8b35cd04839d3029a170f2c1c65"
)
LOCAL_ID = 0x78C38F45
RECORD = 48


def keys_from_local(blob):
    if blob[:4] != b"K4L1" or blob[4] != 1:
        raise ValueError("not a K4L1 key store")
    if int.from_bytes(blob[5:9], "little") != LOCAL_ID:
        raise ValueError("unexpected K4L1 id")
    cipher = AES.new(LOCAL_KEY, AES.MODE_GCM, nonce=blob[9:21])
    cipher.update(blob[:9])
    plain = cipher.decrypt_and_verify(blob[21:-16], blob[-16:])
    if len(plain) % RECORD:
        raise ValueError("key store size %d not a multiple of %d" % (len(plain), RECORD))
    return {plain[i:i + 16]: plain[i + 16:i + RECORD] for i in range(0, len(plain), RECORD)}


def decrypt_blob(blob, keys):
    if blob[:4] != b"ENC4":
        raise ValueError("not an ENC4 container")
    if len(blob) < 53:
        raise ValueError("ENC4 container too short")
    if blob[8] != 1:
        raise ValueError("unsupported ENC4 version %d" % blob[8])
    expected = int.from_bytes(blob[4:8], "little")
    key = keys.get(blob[9:25])
    if key is None:
        raise ValueError("unknown key id %s" % blob[9:25].hex())
    cipher = AES.new(key, AES.MODE_GCM, nonce=blob[25:37])
    cipher.update(blob[:25])
    plain = cipher.decrypt_and_verify(blob[37:-16], blob[-16:])
    data = zlib.decompress(plain)
    if len(data) != expected:
        raise ValueError("size mismatch: expected %d, got %d" % (expected, len(data)))
    return data
