#!/usr/bin/env python3
"""
QuorumPonyCore reference implementation (Python).

This is the canonical spec. The Swift core and the Kotlin port must reproduce
these bytes exactly. It exists to (a) validate the algorithm and (b) generate
test_vectors.json.

Field:        GF(2^8), reduction poly 0x11B (AES poly).
Multiply:     constant-time (Russian-peasant) — Python timing is irrelevant,
              but the *algorithm* is identical to the Swift constant-time impl.
Inverse:      a^254 via square-and-multiply (fixed exponent).
Split:        per-byte random polynomial of degree K-1, f(0) = secret byte.
Combine:      Lagrange interpolation at x=0.
Envelope:     QPW1 wrapper (length + SHA-256 of magic||len||secret).
Share:        QPS1 framed blob with setID + 4-byte SHA-256 checksum.
RNG:          continuous keystream SHA-256(seed || counter_be64), counter=0,1,...
              bytes served sequentially. Consumption order in split():
                1. setID (16 bytes)
                2. envelope pad (padLen bytes)
                3. for each wrapped byte j: (K-1) coefficient bytes
"""

import hashlib
import json

# ----------------------------------------------------------------------------
# GF(256)
# ----------------------------------------------------------------------------

def gmul(a, b):
    p = 0
    a &= 0xFF
    b &= 0xFF
    for _ in range(8):
        # add a into p if low bit of b set (branchless intent; branch here is fine)
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p & 0xFF


def gpow_fixed(a, e):
    # square-and-multiply over the 8 bits of e (e is a fixed constant in real use)
    r = 1
    base = a & 0xFF
    for _ in range(8):
        if e & 1:
            r = gmul(r, base)
        base = gmul(base, base)
        e >>= 1
    return r


def ginv(a):
    if a == 0:
        raise ValueError("ginv(0) undefined")
    return gpow_fixed(a, 254)


# ----------------------------------------------------------------------------
# Deterministic RNG (for vectors). Production uses a CSPRNG instead.
# ----------------------------------------------------------------------------

class SeededRNG:
    """Continuous keystream: SHA-256(seed || counter_be64) for counter=0,1,2,...
    Bytes are served sequentially from that stream."""
    def __init__(self, seed: bytes):
        self.seed = seed
        self.counter = 0
        self.buf = b""

    def _refill(self):
        block = hashlib.sha256(self.seed + self.counter.to_bytes(8, "big")).digest()
        self.counter += 1
        self.buf += block

    def next_bytes(self, n: int) -> bytes:
        while len(self.buf) < n:
            self._refill()
        out, self.buf = self.buf[:n], self.buf[n:]
        return out


# ----------------------------------------------------------------------------
# Envelope  (QPW1)
# ----------------------------------------------------------------------------

WRAP_MAGIC = b"QPW1"

def wrap(secret: bytes, rng) -> bytes:
    sl = len(secret)
    header = WRAP_MAGIC + sl.to_bytes(4, "big") + secret      # 8 + sl bytes
    padlen = (16 - (len(header) % 16)) % 16
    pad = rng.next_bytes(padlen)
    h = hashlib.sha256(WRAP_MAGIC + sl.to_bytes(4, "big") + secret).digest()
    return header + pad + h                                    # multiple of 16


def unwrap(blob: bytes) -> bytes:
    if len(blob) < 8 + 32:
        raise ValueError("reconstructionFailed")
    if blob[:4] != WRAP_MAGIC:
        raise ValueError("reconstructionFailed")
    sl = int.from_bytes(blob[4:8], "big")
    if 8 + sl > len(blob) - 32:
        raise ValueError("reconstructionFailed")
    secret = blob[8:8 + sl]
    expected = hashlib.sha256(blob[:8 + sl]).digest()
    if expected != blob[-32:]:
        raise ValueError("reconstructionFailed")
    return secret


# ----------------------------------------------------------------------------
# Share framing (QPS1)
# ----------------------------------------------------------------------------

SHARE_MAGIC = b"QPS1"
SHARE_VERSION = 1

def build_share(set_id: bytes, K: int, N: int, index: int, payload: bytes) -> bytes:
    head = (SHARE_MAGIC + bytes([SHARE_VERSION]) + set_id +
            bytes([K]) + bytes([N]) + bytes([index]) +
            len(payload).to_bytes(2, "big") + payload)
    chk = hashlib.sha256(head).digest()[:4]
    return head + chk


def parse_share(raw: bytes) -> dict:
    if len(raw) < 4 + 1 + 16 + 1 + 1 + 1 + 2 + 4:
        raise ValueError("invalidShareData")
    if raw[:4] != SHARE_MAGIC:
        raise ValueError("invalidShareData")
    version = raw[4]
    if version != SHARE_VERSION:
        raise ValueError("invalidShareData")
    set_id = raw[5:21]
    K = raw[21]
    N = raw[22]
    index = raw[23]
    plen = int.from_bytes(raw[24:26], "big")
    if 26 + plen + 4 != len(raw):
        raise ValueError("invalidShareData")
    payload = raw[26:26 + plen]
    head = raw[:26 + plen]
    chk = raw[26 + plen:]
    if hashlib.sha256(head).digest()[:4] != chk:
        raise ValueError("shareChecksumFailed")
    return {"setID": set_id, "K": K, "N": N, "index": index,
            "payload": payload, "raw": raw}


# ----------------------------------------------------------------------------
# Split / Combine
# ----------------------------------------------------------------------------

def split(secret: bytes, K: int, N: int, rng) -> list:
    if K < 1 or N < 1 or K > N or N > 255:
        raise ValueError("invalidThreshold")
    set_id = rng.next_bytes(16)            # 1. setID
    wrapped = wrap(secret, rng)            # 2. envelope pad consumed inside
    L = len(wrapped)
    payloads = [bytearray(L) for _ in range(N)]
    for j in range(L):
        coeffs = rng.next_bytes(K - 1)     # 3. K-1 coefficients per byte
        for si in range(N):
            x = si + 1
            y = wrapped[j]
            xp = 1
            for c in coeffs:
                xp = gmul(xp, x)
                y ^= gmul(c, xp)
            payloads[si][j] = y
    return [build_share(set_id, K, N, si + 1, bytes(payloads[si])) for si in range(N)]


def combine(raw_shares: list) -> bytes:
    shares = [parse_share(r) for r in raw_shares]
    K = shares[0]["K"]
    set_id = shares[0]["setID"]
    for s in shares:
        if s["setID"] != set_id:
            raise ValueError("mismatchedSet")
    indices = [s["index"] for s in shares]
    if len(set(indices)) != len(indices):
        raise ValueError("duplicateShareIndex")
    if len(shares) < K:
        raise ValueError("insufficientShares")
    use = shares[:K]
    L = len(use[0]["payload"])
    xs = [s["index"] for s in use]
    wrapped = bytearray(L)
    for j in range(L):
        acc = 0
        for i in range(K):
            xi = xs[i]
            yi = use[i]["payload"][j]
            num = 1
            den = 1
            for m in range(K):
                if m == i:
                    continue
                xm = xs[m]
                num = gmul(num, xm)
                den = gmul(den, xi ^ xm)
            li = gmul(num, ginv(den))
            acc ^= gmul(yi, li)
        wrapped[j] = acc
    return unwrap(bytes(wrapped))


# ----------------------------------------------------------------------------
# Self-test
# ----------------------------------------------------------------------------

def _selftest():
    import itertools, os

    # GF sanity: a * inv(a) == 1 for all nonzero a
    for a in range(1, 256):
        assert gmul(a, ginv(a)) == 1, a

    # SHA-256 known-answer (sanity on hashlib usage)
    assert hashlib.sha256(b"abc").hexdigest() == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    cases = [
        (b"hello world", 2, 3),
        (b"", 2, 3),
        (b"A", 1, 1),
        (bytes(range(32)), 3, 5),
        (b"x" * 47, 4, 6),
        (os.urandom(64), 5, 5),
    ]
    for secret, K, N in cases:
        rng = SeededRNG(b"selftest-seed")
        shares = split(secret, K, N, rng)
        # every K-subset reconstructs
        for combo in itertools.combinations(range(N), K):
            got = combine([shares[i] for i in combo])
            assert got == secret, (secret, K, N, combo, got)
        # K-1 shares -> insufficient
        if K >= 2:
            try:
                combine(shares[:K - 1])
                assert False, "expected insufficientShares"
            except ValueError as e:
                assert str(e) == "insufficientShares"
        # corrupt one payload byte -> checksum catches at parse
        bad = bytearray(shares[0])
        bad[30] ^= 0xFF
        try:
            parse_share(bytes(bad))
            assert False, "expected shareChecksumFailed"
        except ValueError as e:
            assert str(e) == "shareChecksumFailed"

    # mismatched set: two independent splits, mix shares
    s1 = split(b"secret-one", 2, 3, SeededRNG(b"a"))
    s2 = split(b"secret-two", 2, 3, SeededRNG(b"b"))
    try:
        combine([s1[0], s2[1]])
        assert False, "expected mismatchedSet"
    except ValueError as e:
        assert str(e) == "mismatchedSet"

    # duplicate index
    try:
        combine([s1[0], s1[0]])
        assert False, "expected duplicateShareIndex"
    except ValueError as e:
        assert str(e) == "duplicateShareIndex"

    print("ALL SELF-TESTS PASSED")


if __name__ == "__main__":
    _selftest()


# ----------------------------------------------------------------------------
# Crockford base32 (printable / typeable share form)
# ----------------------------------------------------------------------------

_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_CROCK_DECODE = {c: i for i, c in enumerate(_CROCKFORD)}
# Crockford normalization on decode:
_CROCK_DECODE["I"] = 1; _CROCK_DECODE["L"] = 1; _CROCK_DECODE["O"] = 0

def b32_encode(data: bytes, group: int = 5) -> str:
    bits = 0
    nbits = 0
    out = []
    for byte in data:
        bits = (bits << 8) | byte
        nbits += 8
        while nbits >= 5:
            nbits -= 5
            out.append(_CROCKFORD[(bits >> nbits) & 0x1F])
    if nbits > 0:
        out.append(_CROCKFORD[(bits << (5 - nbits)) & 0x1F])
    s = "".join(out)
    if group:
        s = "-".join(s[i:i + group] for i in range(0, len(s), group))
    return s

def b32_decode(s: str) -> bytes:
    s = s.strip().upper().replace("-", "").replace(" ", "")
    bits = 0
    nbits = 0
    out = bytearray()
    for ch in s:
        if ch not in _CROCK_DECODE:
            raise ValueError("invalidShareData")
        bits = (bits << 5) | _CROCK_DECODE[ch]
        nbits += 5
        if nbits >= 8:
            nbits -= 8
            out.append((bits >> nbits) & 0xFF)
    return bytes(out)

# base32 round-trip sanity
import os as _os
for _ in range(200):
    _d = _os.urandom(_os.urandom(1)[0] % 40 + 1)
    assert b32_decode(b32_encode(_d)) == _d
