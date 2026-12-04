import math
import time
from collections import Counter
from typing import Any

from ciphers.vigenere import VigenereCipher
from core.base_attacker import AttackResult, BaseAttacker
from core.languages import get_language


class VigenereAttacker(BaseAttacker):
    name = "Kasiski + Index of Coincidence (IoC) + Log-Likelihood (BIC)"
    target_cipher = "Vigenère"

    def __init__(self, language: str = "en", max_key_length: int = 16) -> None:
        self.lang = get_language(language)
        self.cipher = VigenereCipher(language=language)
        self.max_key_length = max_key_length

    @staticmethod
    def _index_of_coincidence(letters: list[str]) -> float:
        n = len(letters)
        if n < 2:
            return 0.0
        counts = Counter(letters)
        numerator = sum(count * (count - 1) for count in counts.values())
        return numerator / (n * (n - 1))

    def _expected_ioc(self) -> float:
        return sum((pct / 100.0) ** 2 for pct in self.lang.frequencies.values())

    def _log_likelihood(self, letters: list[str]) -> float:
        """Multinomial log-likelihood (higher is better; robust to rare letters)."""
        if not letters:
            return float("-inf")
        log_probs = {
            ch: math.log(pct / 100.0)
            for ch, pct in self.lang.frequencies.items()
        }
        return sum(log_probs[ch] for ch in letters if ch in log_probs)

    def _chi_squared_score(self, letters: list[str]) -> float:
        total = len(letters)
        if total == 0:
            return float("inf")
        counts = Counter(letters)
        score = 0.0
        for letter, expected_pct in self.lang.frequencies.items():
            observed = counts.get(letter, 0)
            expected = total * (expected_pct / 100.0)
            score += ((observed - expected) ** 2) / expected
        return score

    def _kasiski_factors(self, letters: list[str], max_len: int) -> dict[int, int]:
        """Find distances between repeated trigrams and count candidate factors."""
        text = "".join(letters)
        positions: dict[str, list[int]] = {}
        for i in range(len(text) - 2):
            trigram = text[i : i + 3]
            positions.setdefault(trigram, []).append(i)

        factor_counts: Counter[int] = Counter()
        for idxs in positions.values():
            if len(idxs) < 2:
                continue
            for i in range(len(idxs) - 1):
                dist = idxs[i + 1] - idxs[i]
                for factor in range(2, min(dist, max_len) + 1):
                    if dist % factor == 0:
                        factor_counts[factor] += 1

        return dict(factor_counts.most_common(5))

    def _solve_column_shift(self, column: list[str]) -> int:
        """Find the best Caesar shift for a single column using Log-Likelihood."""
        n = self.lang.alphabet_size
        best_shift = 0
        best_ll = float("-inf")

        for shift in range(n):
            shifted = [
                self.lang.upper[(self.lang.upper.index(ch) - shift) % n]
                for ch in column
            ]
            ll = self._log_likelihood(shifted)
            if ll > best_ll:
                best_ll = ll
                best_shift = shift

        return best_shift

    @staticmethod
    def _collapse_repeating_key(key: str) -> str:
        """Reduce periodic keys like 'KEYKEY' to 'KEY'."""
        for period in range(1, len(key) // 2 + 1):
            if len(key) % period == 0 and key[:period] * (len(key) // period) == key:
                return key[:period]
        return key

    def crack(self, ciphertext: str, **kwargs: Any) -> AttackResult:
        if "language" in kwargs and kwargs["language"] != self.lang.code:
            self.lang = get_language(kwargs["language"])
            self.cipher = VigenereCipher(language=self.lang.code)

        max_len = int(kwargs.get("max_key_length", self.max_key_length))
        start = time.perf_counter()

        letters = self.lang.normalize_letters(ciphertext)
        if not letters:
            elapsed_ms = (time.perf_counter() - start) * 1000
            return AttackResult(
                recovered_plaintext=ciphertext,
                recovered_key="",
                elapsed_ms=round(elapsed_ms, 3),
                metadata={"error": "No valid alphabet letters found."},
            )

        n_letters = len(letters)
        effective_max = max(1, min(max_len, n_letters // 2))
        expected_ioc = self._expected_ioc()

        # Step 1: Compute average IoC for each candidate key length
        ioc_table: list[dict[str, Any]] = []
        for length in range(1, effective_max + 1):
            columns = [letters[i::length] for i in range(length)]
            avg_ioc = sum(self._index_of_coincidence(col) for col in columns) / length
            ioc_table.append({
                "key_length": length,
                "avg_ioc": round(avg_ioc, 5),
                "diff_from_expected": round(abs(avg_ioc - expected_ioc), 5),
            })

        # Step 2: Take top IoC candidates plus all of their divisors
        top_lengths_set: set[int] = set()
        for row in sorted(ioc_table, key=lambda r: r["avg_ioc"], reverse=True)[:5]:
            length = row["key_length"]
            top_lengths_set.add(length)
            for d in range(2, length):
                if length % d == 0:
                    top_lengths_set.add(d)
        top_lengths = sorted(top_lengths_set)

        # Step 3: Solve columns with Log-Likelihood and rank keys with BIC
        best_key = ""
        best_plaintext = ciphertext
        best_bic = float("-inf")
        best_chi_sq = float("inf")
        candidates: list[dict[str, Any]] = []
        seen_keys: set[str] = set()

        for length in top_lengths:
            shifts = [self._solve_column_shift(letters[i::length]) for i in range(length)]
            raw_key = "".join(self.lang.upper[s] for s in shifts)
            collapsed_key = self._collapse_repeating_key(raw_key)

            if collapsed_key in seen_keys:
                continue
            seen_keys.add(collapsed_key)

            candidate_text = self.cipher.decrypt(ciphertext, collapsed_key)
            dec_letters = self.lang.normalize_letters(candidate_text)
            ll = self._log_likelihood(dec_letters)
            bic = ll - 0.5 * len(collapsed_key) * math.log(n_letters)
            chi_sq = self._chi_squared_score(dec_letters)

            candidates.append({
                "key": collapsed_key,
                "key_length": len(collapsed_key),
                "bic_score": round(bic, 2),
                "chi_squared": round(chi_sq, 2),
                "preview": candidate_text[:60],
            })

            if bic > best_bic:
                best_bic = bic
                best_chi_sq = chi_sq
                best_key = collapsed_key
                best_plaintext = candidate_text

        elapsed_ms = (time.perf_counter() - start) * 1000
        candidates.sort(key=lambda c: c["bic_score"], reverse=True)

        return AttackResult(
            recovered_plaintext=best_plaintext,
            recovered_key=best_key,
            elapsed_ms=round(elapsed_ms, 3),
            metadata={
                "language": self.lang.name,
                "expected_ioc": round(expected_ioc, 5),
                "bic_score": round(best_bic, 2),
                "chi_squared": round(best_chi_sq, 2),
                "kasiski_top_factors": self._kasiski_factors(letters, effective_max),
                "ioc_table": ioc_table,
                "top_candidates": candidates[:5],
            },
        )
