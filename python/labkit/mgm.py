"""MGM over Magma, in plain Python, for this classroom game only.

Magma is the 64-bit block cipher of RFC 8891, and MGM is the authenticated-encryption mode of RFC 9058.
This file is slow, not constant-time and not reviewed: it exists so that the take-home kit can seal
records the way the page does. Never use it to protect real data.

The tests in tests/test_kit.py check it against RFC 8891 Appendix A.4 and both Magma examples of
RFC 9058 Appendix A.2 (in fixtures/reused-icn.json). You do not need to read it to do the exercises.
"""

# RFC 8891 section 4.1: Pi'_0 .. Pi'_7. Pi'_i substitutes the i-th 4-bit piece, counted from the right.
_PI = (
    (12, 4, 6, 2, 10, 5, 11, 9, 14, 8, 13, 7, 0, 3, 15, 1),
    (6, 8, 2, 3, 9, 10, 5, 12, 1, 14, 4, 7, 11, 13, 0, 15),
    (11, 3, 5, 8, 2, 15, 10, 13, 14, 1, 7, 4, 12, 9, 6, 0),
    (12, 8, 2, 1, 13, 4, 15, 6, 7, 0, 10, 5, 3, 14, 9, 11),
    (7, 15, 5, 10, 8, 1, 6, 13, 0, 9, 3, 14, 11, 4, 2, 12),
    (5, 13, 15, 6, 9, 2, 12, 10, 11, 7, 8, 1, 4, 3, 14, 0),
    (8, 14, 2, 5, 6, 9, 1, 12, 15, 4, 11, 0, 13, 10, 3, 7),
    (1, 7, 14, 13, 0, 5, 8, 3, 4, 15, 10, 6, 9, 12, 11, 2),
)
_MASK32 = 0xFFFFFFFF
BLOCK_BYTES = 8


def _g(k, a):
    """g[k](a) = t(a [+] k) <<< 11 (RFC 8891 section 4.2)."""
    a = (a + k) & _MASK32
    t = 0
    for i in range(8):
        t |= _PI[i][(a >> (4 * i)) & 0xF] << (4 * i)
    return ((t << 11) | (t >> 21)) & _MASK32


class Magma:
    """The block cipher E_K of RFC 8891 section 5.1, encryption only: MGM never decrypts a block."""

    def __init__(self, key):
        if len(key) != 32:
            raise ValueError("a Magma key has 32 bytes")
        first = [int.from_bytes(key[4 * i:4 * i + 4], "big") for i in range(8)]
        self._keys = first * 3 + first[::-1]  # K_1..K_8 three times, then K_8..K_1 (section 4.3)

    def encrypt_block(self, block):
        a1, a0 = int.from_bytes(block[:4], "big"), int.from_bytes(block[4:8], "big")
        for k in self._keys[:31]:  # G[K_1] .. G[K_31]
            a1, a0 = a0, _g(k, a0) ^ a1
        return (_g(self._keys[31], a0) ^ a1).to_bytes(4, "big") + a0.to_bytes(4, "big")  # G*[K_32]


def _times(x, y):
    """X (x) Y in GF(2^64) with f(w) = w^64 + w^4 + w^3 + w + 1 (RFC 9058 section 3)."""
    a, b, r = int.from_bytes(x, "big"), int.from_bytes(y, "big"), 0
    while b:
        if b & 1:
            r ^= a
        b >>= 1
        a <<= 1
        if a >> 64:
            a ^= (1 << 64) | 0x1B
    return r.to_bytes(8, "big")


def _add_right(block):
    """incr_r: add 1 to the right half, modulo 2^32."""
    return block[:4] + ((int.from_bytes(block[4:], "big") + 1) & _MASK32).to_bytes(4, "big")


def _add_left(block):
    """incr_l: add 1 to the left half, modulo 2^32."""
    return ((int.from_bytes(block[:4], "big") + 1) & _MASK32).to_bytes(4, "big") + block[4:]


def _check(icn, a, data):
    if len(icn) != BLOCK_BYTES or icn[0] & 0x80:
        raise ValueError("an ICN is 8 bytes with its top bit 0")
    if not a and not data:
        raise ValueError("MGM must not process empty associated data and empty plaintext together")


def _keystream_xor(cipher, icn, data):
    """RFC 9058 section 4.1 step 1: Y_1 = E_K(0 || ICN), then incr_r; C_i = P_i xor E_K(Y_i)."""
    out = bytearray()
    y = cipher.encrypt_block(icn)
    for start in range(0, len(data), BLOCK_BYTES):
        if start:
            y = _add_right(y)
        stream = cipher.encrypt_block(y)
        out += bytes(p ^ s for p, s in zip(data[start:start + BLOCK_BYTES], stream))
    return bytes(out)


def _tag(cipher, icn, a, c):
    """RFC 9058 section 4.1 step 3, with the full 8-byte tag (S = n = 64)."""
    z = cipher.encrypt_block(bytes([icn[0] | 0x80]) + icn[1:])
    total = 0
    for data in (a, c):
        for start in range(0, len(data), BLOCK_BYTES):
            block = data[start:start + BLOCK_BYTES].ljust(BLOCK_BYTES, b"\0")
            total ^= int.from_bytes(_times(cipher.encrypt_block(z), block), "big")
            z = _add_left(z)
    lengths = (len(a) * 8).to_bytes(4, "big") + (len(c) * 8).to_bytes(4, "big")
    total ^= int.from_bytes(_times(cipher.encrypt_block(z), lengths), "big")
    return cipher.encrypt_block(total.to_bytes(8, "big"))


def seal(key, icn, a, p):
    """MGM-Encrypt(K, ICN, A, P): return the ciphertext and the 8-byte tag."""
    _check(icn, a, p)
    cipher = Magma(key)
    c = _keystream_xor(cipher, icn, p)
    return c, _tag(cipher, icn, a, c)


def open_sealed(key, icn, a, c, tag):
    """MGM-Decrypt: check the tag first, and return the plaintext only if it matches; otherwise None."""
    _check(icn, a, c)
    cipher = Magma(key)
    if _tag(cipher, icn, a, c) != tag:
        return None
    return _keystream_xor(cipher, icn, c)
