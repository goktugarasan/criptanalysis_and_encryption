from core.base_cipher import BaseCipher
from core.languages import get_language


class VigenereCipher(BaseCipher):
    name = "Vigenère"
    category = "Classical (Polyalphabetic)"

    def __init__(self, language: str = "en") -> None:
        self.lang = get_language(language)

    def _parse_key_shifts(self, key: str) -> list[int]:
        key_letters = self.lang.normalize_letters(str(key))
        if not key_letters:
            raise ValueError(f"Key must contain at least one valid {self.lang.name} letter.")
        return [self.lang.upper.index(ch) for ch in key_letters]

    def _transform(self, text: str, key: str, direction: int) -> str:
        shifts = self._parse_key_shifts(key)
        n = self.lang.alphabet_size
        key_len = len(shifts)
        key_pos = 0
        output: list[str] = []

        for char in text:
            if char in self.lang.upper:
                idx = self.lang.upper.index(char)
                shift = shifts[key_pos % key_len] * direction
                output.append(self.lang.upper[(idx + shift) % n])
                key_pos += 1
            elif char in self.lang.lower:
                idx = self.lang.lower.index(char)
                shift = shifts[key_pos % key_len] * direction
                output.append(self.lang.lower[(idx + shift) % n])
                key_pos += 1
            else:
                output.append(char)

        return "".join(output)

    def encrypt(self, plaintext: str, key: str) -> str:
        return self._transform(plaintext, key, direction=1)

    def decrypt(self, ciphertext: str, key: str) -> str:
        return self._transform(ciphertext, key, direction=-1)
