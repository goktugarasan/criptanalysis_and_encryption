import secrets

from core.base_cipher import BaseCipher
from core.languages import get_language


class SubstitutionCipher(BaseCipher):
    name = "Monoalphabetic Substitution"
    category = "Classical (Substitution)"

    def __init__(self, language: str = "en") -> None:
        self.lang = get_language(language)

    def generate_key(self) -> str:
        """Return a random permutation in plaintext alphabet order."""
        letters = list(self.lang.upper)
        secrets.SystemRandom().shuffle(letters)
        return "".join(letters)

    def validate_key(self, key: str) -> str:
        if not isinstance(key, str):
            raise ValueError("Key must be an alphabet permutation string.")
        letters = self.lang.normalize_letters(key)
        if (len(key) != self.lang.alphabet_size or len(letters) != len(key)
                or set(letters) != set(self.lang.upper)):
            raise ValueError(
                f"Key must contain every {self.lang.name} alphabet letter exactly once "
                f"({self.lang.alphabet_size} letters, no spaces)."
            )
        return "".join(letters)

    def _transform(self, text: str, key: str, decrypt: bool) -> str:
        key = self.validate_key(key)
        lower = dict(zip(self.lang.upper, self.lang.lower))
        source = self.lang.upper + self.lang.lower
        target = key + "".join(lower[ch] for ch in key)
        if decrypt:
            source, target = target, source
        return text.translate(str.maketrans(source, target))

    def encrypt(self, plaintext: str, key: str) -> str:
        return self._transform(plaintext, key, False)

    def decrypt(self, ciphertext: str, key: str) -> str:
        return self._transform(ciphertext, key, True)
