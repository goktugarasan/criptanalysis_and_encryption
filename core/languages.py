from dataclasses import dataclass


@dataclass(frozen=True)
class LanguageConfig:
    code: str
    name: str
    upper: str
    lower: str
    frequencies: dict[str, float]  # Uppercase letter -> expected percentage

    @property
    def alphabet_size(self) -> int:
        return len(self.upper)

    def normalize_letters(self, text: str) -> list[str]:
        """Extract only letters in this language, mapped accurately to uppercase."""
        lower_to_upper = dict(zip(self.lower, self.upper))
        upper_set = set(self.upper)
        result: list[str] = []
        for ch in text:
            if ch in upper_set:
                result.append(ch)
            elif ch in lower_to_upper:
                result.append(lower_to_upper[ch])
        return result


ENGLISH = LanguageConfig(
    code="en",
    name="English",
    upper="ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    lower="abcdefghijklmnopqrstuvwxyz",
    frequencies={
        "A": 8.167, "B": 1.492, "C": 2.782, "D": 4.253, "E": 12.702,
        "F": 2.228, "G": 2.015, "H": 6.094, "I": 6.966, "J": 0.153,
        "K": 0.772, "L": 4.025, "M": 2.406, "N": 6.749, "O": 7.507,
        "P": 1.929, "Q": 0.095, "R": 5.987, "S": 6.327, "T": 9.056,
        "U": 2.758, "V": 0.978, "W": 2.360, "X": 0.150, "Y": 1.974,
        "Z": 0.074,
    },
)

TURKISH = LanguageConfig(
    code="tr",
    name="Turkish",
    upper="ABCÇDEFGĞHIİJKLMNOÖPRSŞTUÜVYZ",
    lower="abcçdefgğhıijklmnoöprsştuüvyz",
    frequencies={
        "A": 11.92, "B": 2.84, "C": 0.96, "Ç": 1.16, "D": 4.71,
        "E": 8.91,  "F": 0.46, "G": 1.25, "Ğ": 1.12, "H": 1.21,
        "I": 5.11,  "İ": 8.60, "J": 0.03, "K": 4.68, "L": 5.92,
        "M": 3.75,  "N": 7.49, "O": 2.48, "Ö": 0.78, "P": 0.89,
        "R": 6.72,  "S": 3.01, "Ş": 1.78, "T": 3.31, "U": 3.24,
        "Ü": 1.85,  "V": 0.96, "Y": 3.34, "Z": 1.50,
    },
)

LANGUAGES: dict[str, LanguageConfig] = {
    "en": ENGLISH,
    "tr": TURKISH,
}


def get_language(code: str = "en") -> LanguageConfig:
    if code not in LANGUAGES:
        raise ValueError(f"Unsupported language '{code}'. Choose from: {list(LANGUAGES)}")
    return LANGUAGES[code]
