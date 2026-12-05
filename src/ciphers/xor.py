import secrets

from core.base_cipher import BaseCipher


class XORCipher(BaseCipher):
    name = "XOR / Stream Cipher"
    category = "Symmetric (Stream)"

    @staticmethod
    def parse_key(key: str | bytes) -> bytes:
        if isinstance(key, str):
            try:
                key = bytes.fromhex(key)
            except ValueError as exc:
                raise ValueError("Key must be hexadecimal bytes, e.g. 001122aabbcc.") from exc
        if not isinstance(key, bytes) or not key:
            raise ValueError("Provide a nonempty hexadecimal key or raw key bytes.")
        return key

    @staticmethod
    def parse_ciphertext(ciphertext: str | bytes) -> bytes:
        if isinstance(ciphertext, bytes):
            return ciphertext
        if not isinstance(ciphertext, str):
            raise ValueError("Ciphertext must be a hexadecimal string or raw bytes.")
        try:
            return bytes.fromhex(ciphertext)
        except ValueError as exc:
            raise ValueError("Ciphertext must contain complete hexadecimal byte pairs.") from exc

    @staticmethod
    def generate_key(length: int) -> str:
        if type(length) is not int or length < 1:
            raise ValueError("Keystream length must be a positive integer number of bytes.")
        return secrets.token_bytes(length).hex()

    @staticmethod
    def _xor(data: bytes, stream: bytes) -> bytes:
        if len(stream) < len(data):
            raise ValueError(f"Keystream is too short: need at least {len(data)} bytes, got {len(stream)}. "
                             "Generate a longer key; bytes are not repeated automatically.")
        return bytes(value ^ stream[i] for i, value in enumerate(data))

    def encrypt(self, plaintext: str | bytes, key: str | bytes) -> str:
        if isinstance(plaintext, str):
            plaintext = plaintext.encode("utf-8")
        if not isinstance(plaintext, bytes):
            raise ValueError("Plaintext must be text or raw bytes.")
        return self._xor(plaintext, self.parse_key(key)).hex()

    def decrypt_bytes(self, ciphertext: str | bytes, key: str | bytes) -> bytes:
        return self._xor(self.parse_ciphertext(ciphertext), self.parse_key(key))

    def decrypt(self, ciphertext: str | bytes, key: str | bytes) -> str:
        raw = self.decrypt_bytes(ciphertext, key)
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("Decrypted bytes are not valid UTF-8. Check the key; "
                             "use decrypt_bytes() for binary messages.") from exc
