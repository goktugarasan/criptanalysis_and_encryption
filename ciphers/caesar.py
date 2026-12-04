from core.base_cipher import BaseCipher
from core.languages import get_language


class CaesarCipher(BaseCipher):
    name = "Caesar"
    category = "Classical (Substitution)"

    def __init__(self, language: str = "en") -> None:
        self.lang = get_language(language)

    def _shift_char(self, char: str, shift: int) -> str:
        n = self.lang.alphabet_size
        if char in self.lang.upper:
            idx = self.lang.upper.index(char)
            return self.lang.upper[(idx + shift) % n]
        if char in self.lang.lower:
            idx = self.lang.lower.index(char)
            return self.lang.lower[(idx + shift) % n]
        return char

    def encrypt(self, plaintext: str, key: int) -> str:
        shift = int(key) % self.lang.alphabet_size
        return "".join(self._shift_char(c, shift) for c in plaintext)

    def decrypt(self, ciphertext: str, key: int) -> str:
        shift = int(key) % self.lang.alphabet_size
        return "".join(self._shift_char(c, -shift) for c in ciphertext)
