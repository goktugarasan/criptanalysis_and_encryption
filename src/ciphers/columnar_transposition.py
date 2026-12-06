from core.base_cipher import BaseCipher
from core.languages import get_language


class ColumnarTranspositionCipher(BaseCipher):
    name = "Columnar Transposition"
    category = "Classical (Transposition)"

    def __init__(self, language: str = "en") -> None:
        self.lang = get_language(language)

    def _column_order(self, key: str) -> list[int]:
        letters = self.lang.normalize_letters(str(key))
        if not letters:
            raise ValueError(f"Key must contain at least one valid {self.lang.name} letter.")
        return sorted(
            range(len(letters)),
            key=lambda column: (self.lang.upper.index(letters[column]), column),
        )

    def _format_like(self, letters: list[str], template: str) -> str:
        output: list[str] = []
        letter_index = 0
        lower_to_index = {letter: index for index, letter in enumerate(self.lang.lower)}

        for char in template:
            if char in self.lang.upper:
                letter = letters[letter_index]
                output.append(self.lang.upper[self.lang.upper.index(letter)])
                letter_index += 1
            elif char in lower_to_index:
                letter = letters[letter_index]
                output.append(self.lang.lower[self.lang.upper.index(letter)])
                letter_index += 1
            else:
                output.append(char)

        return "".join(output)

    def encrypt(self, plaintext: str, key: str) -> str:
        order = self._column_order(key)
        letters = self.lang.normalize_letters(plaintext)
        width = len(order)
        transposed = [
            letter
            for column in order
            for letter in letters[column::width]
        ]
        return self._format_like(transposed, plaintext)

    def decrypt(self, ciphertext: str, key: str) -> str:
        order = self._column_order(key)
        letters = self.lang.normalize_letters(ciphertext)
        width = len(order)
        full_rows, remainder = divmod(len(letters), width)
        column_lengths = [
            full_rows + (column < remainder)
            for column in range(width)
        ]
        columns: list[list[str]] = [[] for _ in range(width)]
        offset = 0

        for column in order:
            length = column_lengths[column]
            columns[column] = letters[offset:offset + length]
            offset += length

        plaintext_letters = [
            columns[column][row]
            for row in range(full_rows + bool(remainder))
            for column in range(width)
            if row < len(columns[column])
        ]
        return self._format_like(plaintext_letters, ciphertext)
