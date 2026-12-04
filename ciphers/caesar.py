from core.base_cipher import BaseCipher


class CaesarCipher(BaseCipher):
    name = "Caesar"
    category = "Classical (Substitution)"

    def _shift_char(self, char: str, shift: int) -> str:
        if not char.isalpha():
            return char

        # Use ASCII code of 'A' (65) or 'a' (97) as the base
        base = ord("A") if char.isupper() else ord("a")
        return chr((ord(char) - base + shift) % 26 + base)

    def encrypt(self, plaintext: str, key: int) -> str:
        shift = int(key) % 26
        return "".join(self._shift_char(c, shift) for c in plaintext)

    def decrypt(self, ciphertext: str, key: int) -> str:
        shift = int(key) % 26
        return "".join(self._shift_char(c, -shift) for c in ciphertext)
