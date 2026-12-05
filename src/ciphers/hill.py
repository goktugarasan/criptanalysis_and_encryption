import json
import math
import secrets

from core.base_cipher import BaseCipher
from core.languages import get_language


class HillCipher(BaseCipher):
    name = "Hill Cipher"
    category = "Classical (Matrix Substitution)"

    def __init__(self, language: str = "en") -> None:
        self.lang = get_language(language)

    @staticmethod
    def _determinant(matrix: list[list[int]]) -> int:
        if len(matrix) == 1:
            return matrix[0][0]
        return sum(
            (-1) ** col * value * HillCipher._determinant(
                [row[:col] + row[col + 1:] for row in matrix[1:]]
            )
            for col, value in enumerate(matrix[0])
        )

    def parse_key(self, key: str | list[list[int]]) -> list[list[int]]:
        if isinstance(key, str):
            try:
                key = json.loads(key)
            except json.JSONDecodeError as exc:
                raise ValueError("Enter a JSON matrix, e.g. [[3,3],[2,5]].") from exc
        if (not isinstance(key, list) or len(key) not in (2, 3)
                or any(not isinstance(row, list) or len(row) != len(key) for row in key)
                or any(type(value) is not int for row in key for value in row)):
            raise ValueError("Key must be a square 2x2 or 3x3 matrix of integers.")
        modulus = self.lang.alphabet_size
        matrix = [[value % modulus for value in row] for row in key]
        if math.gcd(self._determinant(matrix), modulus) != 1:
            raise ValueError(f"Key determinant must be coprime to {modulus} (matrix must be invertible).")
        return matrix

    def _inverse_matrix(self, matrix: list[list[int]]) -> list[list[int]]:
        modulus = self.lang.alphabet_size
        inverse_det = pow(self._determinant(matrix), -1, modulus)
        size = len(matrix)
        # Adjugate: transpose the cofactor matrix. No floating-point inversion.
        return [
            [((-1) ** (row + col) * inverse_det * self._determinant(
                [source[:row] + source[row + 1:]
                 for index, source in enumerate(matrix) if index != col]
            )) % modulus for col in range(size)]
            for row in range(size)
        ]

    def generate_key(self, size: int = 2) -> list[list[int]]:
        if type(size) is not int or size not in (2, 3):
            raise ValueError("Matrix size must be 2 or 3.")
        while True:
            matrix = [[secrets.randbelow(self.lang.alphabet_size) for _ in range(size)]
                      for _ in range(size)]
            if math.gcd(self._determinant(matrix), self.lang.alphabet_size) == 1:
                return matrix

    def _transform_blocks(self, values: list[int], matrix: list[list[int]]) -> list[int]:
        size = len(matrix)
        if len(values) % size:
            raise ValueError(f"Letter count must be a multiple of {size} when padding is disabled.")
        return [
            sum(row[j] * values[start + j] for j in range(size)) % self.lang.alphabet_size
            for start in range(0, len(values), size) for row in matrix
        ]

    def _restore_format(self, text: str, values: list[int]) -> str:
        transformed = iter(values)
        output = []
        for char in text:
            if char in self.lang.upper:
                output.append(self.lang.upper[next(transformed)])
            elif char in self.lang.lower:
                output.append(self.lang.lower[next(transformed)])
            else:
                output.append(char)
        return "".join(output)

    def encrypt(self, plaintext: str, key: str | list[list[int]], *, padding: bool = True) -> str:
        matrix = self.parse_key(key)
        values = [self.lang.upper.index(ch) for ch in self.lang.normalize_letters(plaintext)]
        if not values:
            return plaintext
        size = len(matrix)
        extra = size - len(values) % size if padding else 0
        # Count-encoded padding: alphabet[extra] repeated extra times (A=0).
        # Always append a full padding block when the input is already aligned.
        values.extend([extra] * extra)
        result = self._transform_blocks(values, matrix)
        formatted = self._restore_format(plaintext, result[:-extra] if extra else result)
        if extra:
            formatted += "".join(self.lang.upper[value] for value in result[-extra:])
        return formatted

    def decrypt(self, ciphertext: str, key: str | list[list[int]], *, padding: bool = True) -> str:
        matrix = self.parse_key(key)
        values = [self.lang.upper.index(ch) for ch in self.lang.normalize_letters(ciphertext)]
        if not values:
            return ciphertext
        result = self._transform_blocks(values, self._inverse_matrix(matrix))
        extra = 0
        if padding:
            extra = result[-1]
            if (not 1 <= extra <= len(matrix) or result[-extra:] != [extra] * extra
                    or any(ch not in self.lang.upper for ch in ciphertext[-extra:])):
                raise ValueError("Invalid Hill padding. Check the key, language and padding setting.")
        formatted = self._restore_format(ciphertext, result)
        return formatted[:-extra] if extra else formatted
