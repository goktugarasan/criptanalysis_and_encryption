import secrets

from core.base_cipher import BaseCipher


_IP = (
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
)
_FP = (
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
)
_EXPANSION = (
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9,
    8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
)
_P = (
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
    2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25,
)
_PC1 = (
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4,
)
_PC2 = (
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10,
    23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
)
_SHIFTS = (1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1)
_S_BOXES = (
    (
        (14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7),
        (0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8),
        (4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0),
        (15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13),
    ),
    (
        (15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10),
        (3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5),
        (0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15),
        (13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9),
    ),
    (
        (10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8),
        (13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1),
        (13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7),
        (1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12),
    ),
    (
        (7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15),
        (13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9),
        (10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4),
        (3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14),
    ),
    (
        (2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9),
        (14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6),
        (4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14),
        (11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3),
    ),
    (
        (12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11),
        (10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8),
        (9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6),
        (4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13),
    ),
    (
        (4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1),
        (13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6),
        (1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2),
        (6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12),
    ),
    (
        (13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7),
        (1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2),
        (7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8),
        (2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11),
    ),
)


def _permute(value: int, input_width: int, table: tuple[int, ...]) -> int:
    result = 0
    for position in table:
        result = (result << 1) | ((value >> (input_width - position)) & 1)
    return result


def _key_schedule(key: bytes) -> tuple[int, ...]:
    permuted = _permute(int.from_bytes(key, "big"), 64, _PC1)
    left, right = permuted >> 28, permuted & 0x0FFFFFFF
    subkeys: list[int] = []
    for shift in _SHIFTS:
        left = ((left << shift) | (left >> (28 - shift))) & 0x0FFFFFFF
        right = ((right << shift) | (right >> (28 - shift))) & 0x0FFFFFFF
        subkeys.append(_permute((left << 28) | right, 56, _PC2))
    return tuple(subkeys)


def _round_function(right: int, subkey: int) -> int:
    expanded = _permute(right, 32, _EXPANSION) ^ subkey
    substituted = 0
    for box_index, box in enumerate(_S_BOXES):
        six_bits = (expanded >> (42 - 6 * box_index)) & 0x3F
        row = ((six_bits & 0x20) >> 4) | (six_bits & 1)
        column = (six_bits >> 1) & 0x0F
        substituted = (substituted << 4) | box[row][column]
    return _permute(substituted, 32, _P)


def _transform_block(block: int, subkeys: tuple[int, ...]) -> int:
    permuted = _permute(block, 64, _IP)
    left, right = permuted >> 32, permuted & 0xFFFFFFFF
    for subkey in subkeys:
        left, right = right, left ^ _round_function(right, subkey)
    return _permute((right << 32) | left, 64, _FP)


def _effective_key_to_bytes(value: int, key_bits: int) -> bytes:
    effective = value << (56 - key_bits)
    bits = [0] * 64
    for index, position in enumerate(_PC1):
        bits[position - 1] = (effective >> (55 - index)) & 1
    for offset in range(0, 64, 8):
        bits[offset + 7] = 1 ^ (sum(bits[offset:offset + 7]) % 2)
    return int("".join(map(str, bits)), 2).to_bytes(8, "big")


class TwoDESCipher(BaseCipher):
    name = "2DES"
    category = "Symmetric (Block)"
    block_size = 8

    @staticmethod
    def key_from_index(index: int, key_bits: int) -> str:
        if type(key_bits) is not int or not 1 <= key_bits <= 56:
            raise ValueError("Key-space size must be between 1 and 56 bits.")
        if type(index) is not int or not 0 <= index < 1 << key_bits:
            raise ValueError("Key index is outside the selected key space.")
        return _effective_key_to_bytes(index, key_bits).hex()

    @classmethod
    def generate_keypair(cls, key_bits: int = 56) -> tuple[str, str]:
        if type(key_bits) is not int or not 1 <= key_bits <= 56:
            raise ValueError("Key-space size must be between 1 and 56 bits.")
        return tuple(
            cls.key_from_index(secrets.randbelow(1 << key_bits), key_bits)
            for _ in range(2)
        )

    @staticmethod
    def _parse_key(key: str | bytes) -> bytes:
        if isinstance(key, str):
            try:
                parsed = bytes.fromhex(key)
            except ValueError as exc:
                raise ValueError("Each DES key must be exactly 16 hexadecimal characters.") from exc
        elif isinstance(key, bytes):
            parsed = key
        else:
            raise ValueError("Each DES key must be hexadecimal text or 8 raw bytes.")
        if len(parsed) != 8:
            raise ValueError("Each DES key must contain exactly 8 bytes.")
        return parsed

    @classmethod
    def parse_keys(cls, key: tuple[str | bytes, str | bytes] | list[str | bytes]) -> tuple[bytes, bytes]:
        if not isinstance(key, (tuple, list)) or len(key) != 2:
            raise ValueError("Provide two DES keys as a pair.")
        return cls._parse_key(key[0]), cls._parse_key(key[1])

    @staticmethod
    def parse_ciphertext(ciphertext: str | bytes) -> bytes:
        if isinstance(ciphertext, bytes):
            raw = ciphertext
        elif isinstance(ciphertext, str):
            try:
                raw = bytes.fromhex(ciphertext)
            except ValueError as exc:
                raise ValueError("Ciphertext must be hexadecimal bytes.") from exc
        else:
            raise ValueError("Ciphertext must be hexadecimal text or raw bytes.")
        if not raw or len(raw) % 8:
            raise ValueError("Ciphertext must contain one or more complete 8-byte blocks.")
        return raw

    @staticmethod
    def pad_plaintext(plaintext: str | bytes) -> bytes:
        if isinstance(plaintext, str):
            plaintext = plaintext.encode("utf-8")
        if not isinstance(plaintext, bytes):
            raise ValueError("Plaintext must be text or raw bytes.")
        padding = 8 - len(plaintext) % 8
        return plaintext + bytes([padding]) * padding

    @staticmethod
    def _unpad(plaintext: bytes) -> bytes:
        padding = plaintext[-1]
        if not 1 <= padding <= 8 or plaintext[-padding:] != bytes([padding]) * padding:
            raise ValueError("Invalid 2DES padding; check the keys and ciphertext.")
        return plaintext[:-padding]

    def encrypt(self, plaintext: str | bytes, key: tuple[str | bytes, str | bytes]) -> str:
        key1, key2 = self.parse_keys(key)
        subkeys1, subkeys2 = _key_schedule(key1), _key_schedule(key2)
        padded = self.pad_plaintext(plaintext)
        encrypted = bytearray()
        for offset in range(0, len(padded), self.block_size):
            block = int.from_bytes(padded[offset:offset + self.block_size], "big")
            block = _transform_block(block, subkeys1)
            block = _transform_block(block, subkeys2)
            encrypted.extend(block.to_bytes(self.block_size, "big"))
        return encrypted.hex()

    def decrypt_bytes(
        self,
        ciphertext: str | bytes,
        key: tuple[str | bytes, str | bytes],
    ) -> bytes:
        key1, key2 = self.parse_keys(key)
        raw = self.parse_ciphertext(ciphertext)
        subkeys1 = tuple(reversed(_key_schedule(key1)))
        subkeys2 = tuple(reversed(_key_schedule(key2)))
        decrypted = bytearray()
        for offset in range(0, len(raw), self.block_size):
            block = int.from_bytes(raw[offset:offset + self.block_size], "big")
            block = _transform_block(block, subkeys2)
            block = _transform_block(block, subkeys1)
            decrypted.extend(block.to_bytes(self.block_size, "big"))
        return self._unpad(bytes(decrypted))

    def decrypt(
        self,
        ciphertext: str | bytes,
        key: tuple[str | bytes, str | bytes],
    ) -> str:
        raw = self.decrypt_bytes(ciphertext, key)
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(
                "Decrypted bytes are not valid UTF-8; use decrypt_bytes() for binary data."
            ) from exc
