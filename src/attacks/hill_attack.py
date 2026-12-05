import time
import math
from typing import Any

from attacks.substitution_attack import _load_model, _normalize_for_model
from ciphers.hill import HillCipher
from core.base_attacker import AttackResult, BaseAttacker


class HillAttacker(BaseAttacker):
    name = "Known Plaintext / Ciphertext-Only (2x2 N-gram Search)"
    target_cipher = "Hill Cipher"

    def __init__(self, language: str = "en") -> None:
        self.cipher = HillCipher(language)

    def _crack_ciphertext_only(self, ciphertext: str, options: dict[str, Any],
                               start: float) -> AttackResult:
        metadata = {"mode": "ciphertext_only", "language": self.cipher.lang.name,
                    "block_size": options.get("block_size", 2),
                    "method": "Ciphertext-Only / Ranked Decryption Rows + N-grams",
                    "timed_out": False, "rows_evaluated": 0, "candidates_evaluated": 0,
                    "warning": "Statistical candidates, not confirmed recovery. Short or unusual text "
                               "may be ambiguous; a wider row search can improve results."}
        try:
            size = options.get("block_size", 2)
            if type(size) is not int or size != 2:
                raise ValueError("Ciphertext-only attack supports 2x2 Hill only. "
                                 "Use Known Plaintext for 3x3 matrices.")
            timeout = float(options.get("timeout_sec", 10.0))
            breadth = options.get("row_candidates", 64)
            modulus = self.cipher.lang.alphabet_size
            if not math.isfinite(timeout) or not 0 < timeout <= 120:
                raise ValueError("Timeout must be greater than 0 and at most 120 seconds.")
            if type(breadth) is not int or not 1 <= breadth <= modulus * modulus:
                raise ValueError(f"Row candidates must be an integer between 1 and {modulus * modulus}.")
            padding = options.get("padding", True)
            if type(padding) is not bool:
                raise ValueError("Padding must be True or False.")
            alphabet = self.cipher.lang.upper
            values = [alphabet.index(ch) for ch in self.cipher.lang.normalize_letters(ciphertext)]
            if len(values) < 4 or len(values) % 2:
                raise ValueError("Provide at least 4 alphabet letters and an even letter count for 2x2 Hill.")
            metadata.update({"modulus": modulus, "row_candidates_requested": breadth,
                             "timeout_sec": timeout, "letter_count": len(values)})
            if len(values) < 100:
                metadata["warning"] += " Fewer than 100 letters: do not assume the top candidate is correct."
            deadline = start + timeout
            try:
                table, base = _load_model(self.cipher.lang.code)
            except (OSError, ValueError) as exc:
                raise ValueError("Existing English/Turkish n-gram model is missing or invalid.") from exc

            # Precompute scoring positions, keeping the model's word boundaries fixed.
            # Padding is checked per candidate and never included in its language score.
            windows = {}
            for extra in ((1, 2) if padding else (0,)):
                if extra and any(ch not in alphabet for ch in ciphertext[-extra:]):
                    continue
                text = _normalize_for_model(ciphertext[:-extra] if extra else ciphertext, self.cipher.lang)
                position = 0
                template = []
                for ch in text:
                    if ch == " ":
                        template.append(-1)
                    else:
                        template.append(position)
                        position += 1
                windows[extra] = [tuple(template[i:i + 4]) for i in range(len(template) - 3)]
            if not windows:
                raise ValueError("Ciphertext has no valid uppercase padding suffix. Check the padding setting.")

            blocks = list(zip(values[::2], values[1::2]))
            log_probs = [math.log(self.cipher.lang.frequencies[ch] / 100) for ch in alphabet]
            rows = []
            for a in range(modulus):
                if time.perf_counter() >= deadline:
                    metadata["timed_out"] = True
                    break
                for b in range(modulus):
                    # A row of an invertible matrix must be primitive modulo N.
                    if math.gcd(math.gcd(a, b), modulus) != 1:
                        continue
                    decoded = [(a * x + b * y) % modulus for x, y in blocks]
                    rows.append((sum(log_probs[value] for value in decoded), a, b, decoded))
                    metadata["rows_evaluated"] += 1
            rows.sort(key=lambda row: row[0], reverse=True)
            rows = rows[:breadth]
            metadata["row_candidates_used"] = len(rows)
            candidates = []
            for _, a, b, first in rows:
                if metadata["timed_out"] or time.perf_counter() >= deadline:
                    metadata["timed_out"] = True
                    break
                for _, c, d, second in rows:
                    if time.perf_counter() >= deadline:
                        metadata["timed_out"] = True
                        break
                    if math.gcd(a * d - b * c, modulus) != 1:
                        continue
                    extra = second[-1] if padding else 0
                    if extra not in windows or (extra == 2 and first[-1] != 2):
                        continue
                    decoded = [value for pair in zip(first, second) for value in pair]
                    if extra:
                        decoded = decoded[:-extra]
                    # Index -1 is the fixed word-boundary symbol, not a letter.
                    decoded.append(modulus)
                    terms = windows[extra]
                    if not terms:
                        continue
                    score = sum(table[((decoded[w] * base + decoded[x]) * base + decoded[y]) * base
                                      + decoded[z]] for w, x, y, z in terms) / len(terms)
                    metadata["candidates_evaluated"] += 1
                    candidates.append((score, ((a, b), (c, d))))
            candidates.sort(key=lambda candidate: candidate[0], reverse=True)
            top = []
            for score, inverse in candidates[:5]:
                key = self.cipher._inverse_matrix([list(row) for row in inverse])
                plaintext = self.cipher.decrypt(ciphertext, key, padding=padding)
                top.append({"key": key, "score": round(score, 5), "preview": plaintext[:160]})
            if not top:
                raise ValueError("No candidate found within the time limit and selected row breadth. "
                                 "Check language/padding, increase the limits or provide more ciphertext.")
            metadata.update({"score": top[0]["score"], "top_candidates": top,
                             "search_complete": not metadata["timed_out"]})
            key = top[0]["key"]
            return AttackResult(self.cipher.decrypt(ciphertext, key, padding=padding), key,
                                round((time.perf_counter() - start) * 1000, 3), metadata=metadata)
        except (ValueError, TypeError) as exc:
            metadata["error"] = str(exc)
            return AttackResult(None, elapsed_ms=round((time.perf_counter() - start) * 1000, 3),
                                metadata=metadata)

    @staticmethod
    def _solve_field(plain: list[list[int]], encrypted: list[list[int]],
                     size: int, prime: int) -> list[list[int]]:
        # Each row is P_block^T K^T = C_block^T; solve all output coordinates together.
        rows = [[value % prime for value in p + c] for p, c in zip(plain, encrypted)]
        pivot = 0
        for col in range(size):
            selected = next((r for r in range(pivot, len(rows)) if rows[r][col]), None)
            if selected is None:
                continue
            rows[pivot], rows[selected] = rows[selected], rows[pivot]
            inverse = pow(rows[pivot][col], -1, prime)
            rows[pivot] = [(value * inverse) % prime for value in rows[pivot]]
            for r in range(len(rows)):
                if r != pivot:
                    factor = rows[r][col]
                    rows[r] = [(a - factor * b) % prime for a, b in zip(rows[r], rows[pivot])]
            pivot += 1
        if any(not any(row[:size]) and any(row[size:]) for row in rows):
            raise ValueError("Known plaintext and ciphertext are inconsistent with a Hill key.")
        if pivot < size:
            raise ValueError(f"Known blocks are not independent modulo {prime}; provide more known text.")
        return [[rows[col][size + row] for col in range(size)] for row in range(size)]

    def crack(self, ciphertext: str, **kwargs: Any) -> AttackResult:
        start = time.perf_counter()
        if "language" in kwargs:
            self.cipher = HillCipher(kwargs["language"])
        mode = kwargs.get("mode", "known_plaintext")
        if mode == "ciphertext_only":
            return self._crack_ciphertext_only(ciphertext, kwargs, start)
        size = kwargs.get("block_size", 2)
        metadata = {"language": self.cipher.lang.name, "block_size": size,
                    "method": "Known Plaintext / Modular Linear Algebra"}
        try:
            if mode != "known_plaintext":
                raise ValueError("Use 'known_plaintext' or 'ciphertext_only' attack mode.")
            if type(size) is not int or size not in (2, 3):
                raise ValueError("Block size must be 2 or 3.")
            known = kwargs.get("known_plaintext", "")
            paired = kwargs.get("known_ciphertext", ciphertext)
            if not isinstance(known, str) or not isinstance(paired, str):
                raise ValueError("Known plaintext and ciphertext must be text strings.")
            alphabet = self.cipher.lang.upper
            plain = [alphabet.index(ch) for ch in self.cipher.lang.normalize_letters(known)]
            encrypted = [alphabet.index(ch) for ch in self.cipher.lang.normalize_letters(paired)]
            used = len(plain) // size * size
            if used < size * size:
                raise ValueError(f"Provide at least {size * size} known alphabet letters in aligned blocks.")
            if len(encrypted) < used:
                raise ValueError("Known ciphertext is shorter than the complete known plaintext blocks.")
            p_blocks = [plain[i:i + size] for i in range(0, used, size)]
            c_blocks = [encrypted[i:i + size] for i in range(0, used, size)]
            modulus = self.cipher.lang.alphabet_size
            if modulus == 26:
                # Z_26 is not a field: solve separately modulo 2 and 13, then use CRT.
                key2 = self._solve_field(p_blocks, c_blocks, size, 2)
                key13 = self._solve_field(p_blocks, c_blocks, size, 13)
                key = [[(13 * a + 14 * b) % 26 for a, b in zip(row2, row13)]
                       for row2, row13 in zip(key2, key13)]
            else:
                key = self._solve_field(p_blocks, c_blocks, size, modulus)
            key = self.cipher.parse_key(key)
            plaintext = self.cipher.decrypt(ciphertext, key, padding=kwargs.get("padding", True))
            metadata.update({"known_blocks_used": len(p_blocks), "known_letters_used": used,
                             "unused_partial_letters": len(plain) - used, "modulus": modulus})
            return AttackResult(plaintext, key, round((time.perf_counter() - start) * 1000, 3),
                                metadata=metadata)
        except ValueError as exc:
            metadata["error"] = str(exc)
            return AttackResult(None, elapsed_ms=round((time.perf_counter() - start) * 1000, 3),
                                metadata=metadata)
