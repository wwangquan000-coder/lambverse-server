"""Pure-Python Ethereum crypto primitives (no external deps).

Implements Keccak-256 (original Keccak padding, NOT NIST SHA3) and
secp256k1 ECDSA signing with RFC 6979 deterministic nonces, producing
65-byte r||s||v signatures compatible with Solidity ecrecover /
OpenZeppelin ECDSA.recover over EIP-191 prefixed hashes.

Security note: this is for the mint-authorization signer only. The signer
key must be generated on the production server, stored in an env var /
secret manager, and never sent through chat. Local tests use a throwaway
key generated in-process.
"""
import hashlib
import hmac as hmac_mod

# --- Keccak-f[1600] ---------------------------------------------------------
_RC = [0x0000000000000001,0x0000000000008082,0x800000000000808A,0x8000000080008000,
       0x000000000000808B,0x0000000080000001,0x8000000080008081,0x8000000000008009,
       0x000000000000008A,0x0000000000000088,0x0000000080008009,0x000000008000000A,
       0x000000008000808B,0x800000000000008B,0x8000000000008089,0x8000000000008003,
       0x8000000000008002,0x8000000000000080,0x000000000000800A,0x800000008000000A,
       0x8000000080008081,0x8000000000008080,0x0000000080000001,0x8000000080008008]
_RHO = [0,1,62,28,27,36,44,6,55,20,3,10,43,25,39,41,45,15,21,8,18,2,61,56,14]
_PI = [0,10,20,5,15,16,1,11,21,6,7,17,2,12,22,23,8,18,3,13,14,24,9,19,4]
_MASK = (1 << 64) - 1

def _rot(x, n):
    return ((x << n) | (x >> (64 - n))) & _MASK if n else x

def _keccak_f(state):
    for rc in _RC:
        c = [state[x] ^ state[x+5] ^ state[x+10] ^ state[x+15] ^ state[x+20] for x in range(5)]
        d = [c[(x-1) % 5] ^ _rot(c[(x+1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x+5*y] ^= d[x]
        b = [0]*25
        for i in range(25):
            b[_PI[i]] = _rot(state[i], _RHO[i])
        for x in range(5):
            for y in range(5):
                state[x+5*y] = b[x+5*y] ^ ((~b[(x+1) % 5 + 5*y]) & b[(x+2) % 5 + 5*y]) & _MASK
        state[0] ^= rc
    return state

def keccak256(data: bytes) -> bytes:
    rate = 136  # 1088 bits for 256-bit output
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != rate - 1:
        padded.append(0x00)
    padded.append(0x80)
    state = [0]*25
    for off in range(0, len(padded), rate):
        block = padded[off:off+rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[i*8:(i+1)*8], "little")
        state = _keccak_f(state)
    out = b""
    while len(out) < 32:
        for i in range(rate // 8):
            out += state[i].to_bytes(8, "little")
        if len(out) < 32:
            state = _keccak_f(state)
    return out[:32]

# --- secp256k1 ---------------------------------------------------------------
_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
      0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

def _add(p1, p2):
    if p1 is None: return p2
    if p2 is None: return p1
    x1, y1 = p1; x2, y2 = p2
    if x1 == x2 and (y1 + y2) % _P == 0: return None
    if p1 == p2:
        lam = (3 * x1 * x1) * pow(2 * y1, -1, _P) % _P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, _P) % _P
    x3 = (lam * lam - x1 - x2) % _P
    return (x3, (lam * (x1 - x3) - y1) % _P)

def _mul(k, point=_G):
    result = None
    addend = point
    while k:
        if k & 1: result = _add(result, addend)
        addend = _add(addend, addend)
        k >>= 1
    return result

def privkey_to_address(privkey: bytes) -> str:
    d = int.from_bytes(privkey, "big")
    x, y = _mul(d)
    pub = x.to_bytes(32, "big") + y.to_bytes(32, "big")
    return "0x" + keccak256(pub)[-20:].hex()

def _rfc6979_k(privkey: bytes, msg_hash: bytes) -> int:
    # RFC 6979 with HMAC-SHA256, bits2octets reduction mod n
    z = (int.from_bytes(msg_hash, "big") % _N).to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac_mod.new(k, v + b"\x00" + privkey + z, hashlib.sha256).digest()
    v = hmac_mod.new(k, v, hashlib.sha256).digest()
    k = hmac_mod.new(k, v + b"\x01" + privkey + z, hashlib.sha256).digest()
    v = hmac_mod.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac_mod.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < _N:
            return cand
        k = hmac_mod.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac_mod.new(k, v, hashlib.sha256).digest()

def sign_hash(privkey: bytes, msg_hash: bytes) -> bytes:
    """Sign a 32-byte hash; returns 65-byte r||s||v with low-s and v in {27,28}."""
    d = int.from_bytes(privkey, "big")
    z = int.from_bytes(msg_hash, "big")
    k = _rfc6979_k(privkey, msg_hash)
    rx, ry = _mul(k)
    r = rx % _N
    s = (pow(k, -1, _N) * (z + r * d)) % _N
    rec_id = ry & 1
    if s > _N // 2:  # low-s normalization (OpenZeppelin rejects high-s)
        s = _N - s
        rec_id ^= 1
    return r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([27 + rec_id])

def eip191_hash(digest: bytes) -> bytes:
    return keccak256(b"\x19Ethereum Signed Message:\n32" + digest)

def authorization_digest(chain_id: int, contract: str, wallet: str,
                         x_account_hash: bytes, expiry: int, nonce: bytes) -> bytes:
    """Mirror Lambverse.authorizationDigest (abi.encodePacked layout)."""
    packed = (
        b"LambverseMint:"
        + chain_id.to_bytes(32, "big")
        + bytes.fromhex(contract.removeprefix("0x"))
        + bytes.fromhex(wallet.removeprefix("0x"))
        + x_account_hash
        + expiry.to_bytes(32, "big")
        + nonce
    )
    return keccak256(packed)

def account_hash(provider: str, user_id: str) -> bytes:
    """One-per-account hash bound into the authorization. Provider-prefixed
    so a GitHub id and an X id can never collide; contract only sees bytes32."""
    return keccak256((f"{provider}:" + str(user_id)).encode())

def x_account_hash(x_user_id: str) -> bytes:
    return account_hash("x", x_user_id)
