import secrets

from core.base_cipher import BaseCipher


def _gf_mul(a: int, b: int) -> int:
    """Multiply two bytes in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1."""
    result = 0
    for _ in range(8):
        if b & 1:
            result ^= a
        high_bit = a & 0x80
        a = (a << 1) & 0xFF
        if high_bit:
            a ^= 0x1B
        b >>= 1
    return result


def _gf_inv(a: int) -> int:
    """Compute multiplicative inverse in GF(2^8), mapping 0 to 0."""
    if a == 0:
        return 0
    # a^254 == a^-1 in GF(2^8)*
    result = 1
    base = a
    exp = 254
    while exp:
        if exp & 1:
            result = _gf_mul(result, base)
        base = _gf_mul(base, base)
        exp >>= 1
    return result


def _rotl8(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (8 - shift))) & 0xFF


def _build_sboxes() -> tuple[tuple[int, ...], tuple[int, ...]]:
    sbox = [0] * 256
    inv_sbox = [0] * 256
    for byte in range(256):
        inv = _gf_inv(byte)
        sub = inv ^ _rotl8(inv, 1) ^ _rotl8(inv, 2) ^ _rotl8(inv, 3) ^ _rotl8(inv, 4) ^ 0x63
        sbox[byte] = sub
        inv_sbox[sub] = byte
    return tuple(sbox), tuple(inv_sbox)


_SBOX, _INV_SBOX = _build_sboxes()

_MUL2 = tuple(_gf_mul(x, 2) for x in range(256))
_MUL3 = tuple(_gf_mul(x, 3) for x in range(256))
_MUL9 = tuple(_gf_mul(x, 9) for x in range(256))
_MUL11 = tuple(_gf_mul(x, 11) for x in range(256))
_MUL13 = tuple(_gf_mul(x, 13) for x in range(256))
_MUL14 = tuple(_gf_mul(x, 14) for x in range(256))

_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)

_KEY_BITS_TO_ROUNDS = {16: 10, 24: 12, 32: 14}


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _key_expansion(key: bytes) -> tuple[bytes, ...]:
    """Expand a 16-, 24-, or 32-byte AES key into (Nr + 1) 16-byte round keys."""
    nk = len(key) // 4
    nr = _KEY_BITS_TO_ROUNDS[len(key)]
    total_words = 4 * (nr + 1)
    words: list[list[int]] = [list(key[4 * i:4 * i + 4]) for i in range(nk)]

    for i in range(nk, total_words):
        temp = words[i - 1][:]
        if i % nk == 0:
            temp = [_SBOX[temp[1]], _SBOX[temp[2]], _SBOX[temp[3]], _SBOX[temp[0]]]
            temp[0] ^= _RCON[(i // nk) - 1]
        elif nk > 6 and i % nk == 4:
            temp = [_SBOX[b] for b in temp]
        prev = words[i - nk]
        words.append([prev[j] ^ temp[j] for j in range(4)])

    return tuple(
        bytes(b for word in words[4 * r:4 * r + 4] for b in word)
        for r in range(nr + 1)
    )


def _add_round_key(state: list[int], round_key: bytes) -> None:
    for i in range(16):
        state[i] ^= round_key[i]


def _sub_bytes(state: list[int]) -> None:
    for i in range(16):
        state[i] = _SBOX[state[i]]


def _inv_sub_bytes(state: list[int]) -> None:
    for i in range(16):
        state[i] = _INV_SBOX[state[i]]


def _shift_rows(state: list[int]) -> None:
    state[1], state[5], state[9], state[13] = state[5], state[9], state[13], state[1]
    state[2], state[6], state[10], state[14] = state[10], state[14], state[2], state[6]
    state[3], state[7], state[11], state[15] = state[15], state[3], state[7], state[11]


def _inv_shift_rows(state: list[int]) -> None:
    state[1], state[5], state[9], state[13] = state[13], state[1], state[5], state[9]
    state[2], state[6], state[10], state[14] = state[10], state[14], state[2], state[6]
    state[3], state[7], state[11], state[15] = state[7], state[11], state[15], state[3]


def _mix_columns(state: list[int]) -> None:
    for col in range(0, 16, 4):
        s0, s1, s2, s3 = state[col], state[col + 1], state[col + 2], state[col + 3]
        state[col] = _MUL2[s0] ^ _MUL3[s1] ^ s2 ^ s3
        state[col + 1] = s0 ^ _MUL2[s1] ^ _MUL3[s2] ^ s3
        state[col + 2] = s0 ^ s1 ^ _MUL2[s2] ^ _MUL3[s3]
        state[col + 3] = _MUL3[s0] ^ s1 ^ s2 ^ _MUL2[s3]


def _inv_mix_columns(state: list[int]) -> None:
    for col in range(0, 16, 4):
        s0, s1, s2, s3 = state[col], state[col + 1], state[col + 2], state[col + 3]
        state[col] = _MUL14[s0] ^ _MUL11[s1] ^ _MUL13[s2] ^ _MUL9[s3]
        state[col + 1] = _MUL9[s0] ^ _MUL14[s1] ^ _MUL11[s2] ^ _MUL13[s3]
        state[col + 2] = _MUL13[s0] ^ _MUL9[s1] ^ _MUL14[s2] ^ _MUL11[s3]
        state[col + 3] = _MUL11[s0] ^ _MUL13[s1] ^ _MUL9[s2] ^ _MUL14[s3]


def _encrypt_block(block: bytes, round_keys: tuple[bytes, ...]) -> bytes:
    state = list(block)
    nr = len(round_keys) - 1
    _add_round_key(state, round_keys[0])
    for r in range(1, nr):
        _sub_bytes(state)
        _shift_rows(state)
        _mix_columns(state)
        _add_round_key(state, round_keys[r])
    _sub_bytes(state)
    _shift_rows(state)
    _add_round_key(state, round_keys[nr])
    return bytes(state)


def _decrypt_block(block: bytes, round_keys: tuple[bytes, ...]) -> bytes:
    state = list(block)
    nr = len(round_keys) - 1
    _add_round_key(state, round_keys[nr])
    for r in range(nr - 1, 0, -1):
        _inv_shift_rows(state)
        _inv_sub_bytes(state)
        _add_round_key(state, round_keys[r])
        _inv_mix_columns(state)
    _inv_shift_rows(state)
    _inv_sub_bytes(state)
    _add_round_key(state, round_keys[0])
    return bytes(state)


class AESCipher(BaseCipher):
    """From-scratch NIST FIPS 197 AES-CBC implementation with PKCS#7 padding."""

    name = "AES (CBC)"
    category = "Symmetric (Block)"
    block_size = 16
    SUPPORTED_KEY_BITS = (128, 192, 256)

    @classmethod
    def generate_key(cls, key_bits: int = 128) -> str:
        if type(key_bits) is not int or key_bits not in cls.SUPPORTED_KEY_BITS:
            raise ValueError("AES key size must be 128, 192, or 256 bits.")
        return secrets.token_hex(key_bits // 8)

    @staticmethod
    def generate_iv() -> str:
        return secrets.token_hex(16)

    @staticmethod
    def parse_key(key: str | bytes) -> bytes:
        if isinstance(key, str):
            try:
                parsed = bytes.fromhex(key)
            except ValueError as exc:
                raise ValueError("AES key must be hexadecimal text (32, 48, or 64 hex chars).") from exc
        elif isinstance(key, bytes):
            parsed = key
        else:
            raise ValueError("AES key must be hexadecimal text or raw bytes.")
        if len(parsed) not in _KEY_BITS_TO_ROUNDS:
            raise ValueError("AES key must be 16, 24, or 32 bytes (128, 192, or 256 bits).")
        return parsed

    @staticmethod
    def parse_iv(iv: str | bytes) -> bytes:
        if isinstance(iv, str):
            try:
                parsed = bytes.fromhex(iv)
            except ValueError as exc:
                raise ValueError("AES IV must be 32 hexadecimal characters.") from exc
        elif isinstance(iv, bytes):
            parsed = iv
        else:
            raise ValueError("AES IV must be hexadecimal text or 16 raw bytes.")
        if len(parsed) != 16:
            raise ValueError("AES IV must contain exactly 16 bytes.")
        return parsed

    @classmethod
    def parse_ciphertext(cls, ciphertext: str | bytes) -> bytes:
        if isinstance(ciphertext, bytes):
            raw = ciphertext
        elif isinstance(ciphertext, str):
            try:
                raw = bytes.fromhex(ciphertext)
            except ValueError as exc:
                raise ValueError("Ciphertext must be hexadecimal bytes.") from exc
        else:
            raise ValueError("Ciphertext must be hexadecimal text or raw bytes.")
        if not raw or len(raw) % cls.block_size:
            raise ValueError("Ciphertext must contain one or more complete 16-byte blocks.")
        if len(raw) < 2 * cls.block_size:
            raise ValueError("CBC ciphertext must include a 16-byte IV followed by at least one 16-byte block.")
        return raw

    @classmethod
    def pad_plaintext(cls, plaintext: str | bytes) -> bytes:
        if isinstance(plaintext, str):
            plaintext = plaintext.encode("utf-8")
        if not isinstance(plaintext, bytes):
            raise ValueError("Plaintext must be text or raw bytes.")
        padding = cls.block_size - len(plaintext) % cls.block_size
        return plaintext + bytes([padding]) * padding

    @classmethod
    def unpad_plaintext(cls, padded: bytes) -> bytes:
        if not padded or len(padded) % cls.block_size:
            raise ValueError("Invalid AES PKCS#7 padding; check the key and ciphertext.")
        padding = padded[-1]
        if not 1 <= padding <= cls.block_size or padded[-padding:] != bytes([padding]) * padding:
            raise ValueError("Invalid AES PKCS#7 padding; check the key and ciphertext.")
        return padded[:-padding]

    def encrypt_block(self, block: bytes, key: str | bytes) -> bytes:
        if not isinstance(block, bytes) or len(block) != self.block_size:
            raise ValueError("Block must contain exactly 16 bytes.")
        round_keys = _key_expansion(self.parse_key(key))
        return _encrypt_block(block, round_keys)

    def decrypt_block(self, block: bytes, key: str | bytes) -> bytes:
        if not isinstance(block, bytes) or len(block) != self.block_size:
            raise ValueError("Block must contain exactly 16 bytes.")
        round_keys = _key_expansion(self.parse_key(key))
        return _decrypt_block(block, round_keys)

    def encrypt(
        self,
        plaintext: str | bytes,
        key: str | bytes,
        iv: str | bytes | None = None,
    ) -> str:
        round_keys = _key_expansion(self.parse_key(key))
        padded = self.pad_plaintext(plaintext)
        iv_bytes = self.parse_iv(iv) if iv is not None else secrets.token_bytes(self.block_size)
        out = bytearray(iv_bytes)
        prev = iv_bytes
        for offset in range(0, len(padded), self.block_size):
            block = _xor_bytes(padded[offset:offset + self.block_size], prev)
            cipher_block = _encrypt_block(block, round_keys)
            out.extend(cipher_block)
            prev = cipher_block
        return out.hex()

    def decrypt_bytes(
        self,
        ciphertext: str | bytes,
        key: str | bytes,
    ) -> bytes:
        round_keys = _key_expansion(self.parse_key(key))
        raw = self.parse_ciphertext(ciphertext)
        prev = raw[:self.block_size]
        decrypted = bytearray()
        for offset in range(self.block_size, len(raw), self.block_size):
            cipher_block = raw[offset:offset + self.block_size]
            plain_block = _xor_bytes(_decrypt_block(cipher_block, round_keys), prev)
            decrypted.extend(plain_block)
            prev = cipher_block
        return self.unpad_plaintext(bytes(decrypted))

    def decrypt(
        self,
        ciphertext: str | bytes,
        key: str | bytes,
    ) -> str:
        raw = self.decrypt_bytes(ciphertext, key)
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(
                "Decrypted bytes are not valid UTF-8; use decrypt_bytes() for binary data."
            ) from exc
