import time
import math
import json
from functools import lru_cache
from heapq import nlargest
from itertools import product
from pathlib import Path
from typing import Any

from ciphers.hill import HillCipher
from core.base_attacker import AttackResult, BaseAttacker
from core.ngram import load_model as _load_model, normalize_for_model as _normalize_for_model


class HillAttacker(BaseAttacker):
    name = "Known Plaintext / Ciphertext-Only (Automatic 2x2 / 3x3 N-gram Search)"
    target_cipher = "Hill Cipher"

    def __init__(self, language: str = "en") -> None:
        self.cipher = HillCipher(language)

    @staticmethod
    @lru_cache(maxsize=2)
    def _bigram_scores(language: str) -> list[float]:
        # Marginalize the existing trigram counts; no new model or training data.
        alphabet = HillCipher(language).lang.upper + " "
        indices = {ch: i for i, ch in enumerate(alphabet)}
        base = len(alphabet)
        path = Path(__file__).resolve().parents[2] / "data" / "substitution" / f"{language}.json"
        grams = json.loads(path.read_text(encoding="utf-8"))["counts"]["3"]
        counts = [0] * (base * base)
        for gram, count in grams.items():
            a, b, c = (indices[ch] for ch in gram)
            counts[a * base + b] += count
            counts[b * base + c] += count
        total = sum(counts)
        return [math.log(max(0.1, count) / total) for count in counts]

    def _plaintext_score(self, plaintext: str) -> float:
        table, base = _load_model(self.cipher.lang.code)
        alphabet = self.cipher.lang.upper + " "
        indices = {ch: i for i, ch in enumerate(alphabet)}
        values = [indices[ch] for ch in _normalize_for_model(plaintext, self.cipher.lang)]
        if len(values) < 4:
            return float("-inf")
        return sum(table[((a * base + b) * base + c) * base + d]
                   for a, b, c, d in zip(values, values[1:], values[2:], values[3:])) / (len(values) - 3)

    def _crack_ciphertext_only_3(self, ciphertext: str, options: dict[str, Any],
                                 start: float) -> AttackResult:
        metadata = {"mode": "ciphertext_only", "language": self.cipher.lang.name,
                    "block_size": 3, "method": "Ciphertext-Only / Ranked Rows + Pair Beam + N-grams",
                    "timed_out": False, "rows_evaluated": 0, "pairs_evaluated": 0,
                    "candidates_evaluated": 0, "warning": "Statistical row/pair-pruned search, "
                    "not guaranteed recovery. Short or unusual text and narrow beams can select a wrong key."}
        try:
            timeout = float(options.get("timeout_sec", 30.0))
            breadth = options.get("row_candidates", 64)
            padding = options.get("padding", True)
            modulus = self.cipher.lang.alphabet_size
            if not math.isfinite(timeout) or not 0 < timeout <= 120:
                raise ValueError("Timeout must be greater than 0 and at most 120 seconds.")
            if type(breadth) is not int or not 1 <= breadth <= modulus * modulus:
                raise ValueError(f"Row candidates must be an integer between 1 and {modulus * modulus}.")
            if type(padding) is not bool:
                raise ValueError("Padding must be True or False.")
            alphabet = self.cipher.lang.upper
            values = [alphabet.index(ch) for ch in self.cipher.lang.normalize_letters(ciphertext)]
            if len(values) < 6 or len(values) % 3:
                raise ValueError("Provide at least 6 alphabet letters and a letter count divisible by 3.")
            metadata.update({"modulus": modulus, "row_candidates_requested": breadth,
                             "timeout_sec": timeout, "letter_count": len(values)})
            if len(values) < 100:
                metadata["warning"] += " Fewer than 100 letters: recovery is especially uncertain."
            deadline = start + timeout
            try:
                table, base = _load_model(self.cipher.lang.code)
                bigrams = self._bigram_scores(self.cipher.lang.code)
            except (OSError, ValueError) as exc:
                raise ValueError("Existing English/Turkish n-gram model is missing or invalid.") from exc
            windows = {}
            for extra in ((1, 2, 3) if padding else (0,)):
                if extra and any(ch not in alphabet for ch in ciphertext[-extra:]):
                    continue
                text = _normalize_for_model(ciphertext[:-extra] if extra else ciphertext, self.cipher.lang)
                position, template = 0, []
                for ch in text:
                    template.append(-1 if ch == " " else position)
                    position += ch != " "
                windows[extra] = [tuple(template[i:i + 4]) for i in range(len(template) - 3)]
            if not windows:
                raise ValueError("Ciphertext has no valid uppercase padding suffix. Check the padding setting.")
            blocks = list(zip(values[::3], values[1::3], values[2::3]))
            log_probs = [math.log(self.cipher.lang.frequencies[ch] / 100) for ch in alphabet]

            def enumerate_rows():
                for index, row in enumerate(product(range(modulus), repeat=3)):
                    if index % 64 == 0 and time.perf_counter() >= deadline:
                        metadata["timed_out"] = True
                        return
                    if math.gcd(*row, modulus) != 1:
                        continue
                    a, b, c = row
                    decoded = [(a * x + b * y + c * z) % modulus for x, y, z in blocks]
                    metadata["rows_evaluated"] += 1
                    yield sum(log_probs[value] for value in decoded), row, decoded

            rows = nlargest(breadth, enumerate_rows(), key=lambda row: row[0])
            metadata["row_candidates_used"] = len(rows)
            normalized = _normalize_for_model(ciphertext, self.cipher.lang)
            positions = [i for i, ch in enumerate(normalized) if ch != " "]
            # Pair evidence uses true word boundaries and excludes the final padding block.
            separated = [positions[i + 1] != positions[i] + 1
                         for i in range(0, len(values), 3)]
            pair_length = len(blocks) - int(padding)

            def enumerate_pairs():
                for first in rows:
                    for second in rows:
                        if time.perf_counter() >= deadline:
                            metadata["timed_out"] = True
                            return
                        a, b, c = first[1]
                        d, e, f = second[1]
                        cross = (b * f - c * e, c * d - a * f, a * e - b * d)
                        # Necessary rank-two condition over every prime factor of N.
                        if math.gcd(*cross, modulus) != 1:
                            continue
                        score = sum(
                            bigrams[x * base + modulus] + bigrams[modulus * base + y]
                            if separated[i] else bigrams[x * base + y]
                            for i, (x, y) in enumerate(zip(first[2][:pair_length], second[2][:pair_length]))
                        )
                        metadata["pairs_evaluated"] += 1
                        yield score, first, second, cross

            pairs = [] if metadata["timed_out"] else nlargest(
                max(32, 2 * breadth), enumerate_pairs(), key=lambda pair: pair[0]
            )
            metadata["pair_candidates_used"] = len(pairs)
            candidates = []
            for _, first, second, cross in pairs:
                for third in rows:
                    if time.perf_counter() >= deadline:
                        metadata["timed_out"] = True
                        break
                    if math.gcd(sum(a * b for a, b in zip(cross, third[1])), modulus) != 1:
                        continue
                    extra = third[2][-1] if padding else 0
                    if extra not in windows:
                        continue
                    tail = [first[2][-1], second[2][-1], third[2][-1]]
                    if extra and tail[-extra:] != [extra] * extra:
                        continue
                    decoded = [value for block in zip(first[2], second[2], third[2]) for value in block]
                    if extra:
                        decoded = decoded[:-extra]
                    decoded.append(modulus)
                    terms = windows[extra]
                    if not terms:
                        continue
                    score = sum(table[((decoded[w] * base + decoded[x]) * base + decoded[y]) * base
                                      + decoded[z]] for w, x, y, z in terms) / len(terms)
                    metadata["candidates_evaluated"] += 1
                    candidates.append((score, (first[1], second[1], third[1])))
                if metadata["timed_out"]:
                    break
            top = []
            for score, inverse in nlargest(5, candidates, key=lambda candidate: candidate[0]):
                key = self.cipher._inverse_matrix([list(row) for row in inverse])
                plaintext = self.cipher.decrypt(ciphertext, key, padding=padding)
                top.append({"key": key, "score": round(score, 5), "preview": plaintext[:160]})
            if not top:
                raise ValueError("No 3x3 candidate found within the time limit and row/pair breadth. "
                                 "Increase the limits, check padding/language or provide more ciphertext.")
            metadata.update({"score": top[0]["score"], "top_candidates": top,
                             "search_complete": not metadata["timed_out"]})
            return AttackResult(self.cipher.decrypt(ciphertext, top[0]["key"], padding=padding),
                                top[0]["key"], round((time.perf_counter() - start) * 1000, 3), metadata=metadata)
        except (ValueError, TypeError) as exc:
            metadata["error"] = str(exc)
            return AttackResult(None, elapsed_ms=round((time.perf_counter() - start) * 1000, 3), metadata=metadata)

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
            timeout = float(options.get("timeout_sec", 30.0))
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
        size = kwargs.get("block_size", "auto")
        if type(size) is int and size in (2, 3):
            result = self._crack_single(ciphertext, **kwargs)
            if result.recovered_key is not None:
                result.metadata["estimated_block_size"] = size
            return result
        metadata = {"mode": mode, "language": self.cipher.lang.name, "block_size": "auto",
                    "compatible_sizes": [], "attempted_sizes": [], "size_results": [],
                    "timed_out": False, "warning": "Matrix size and plaintext are estimates. "
                    "Length compatibility alone does not identify a key or matrix size."}
        try:
            if size != "auto":
                raise ValueError("Block size must be 2, 3 or 'auto'.")
            if mode not in ("known_plaintext", "ciphertext_only"):
                raise ValueError("Use 'known_plaintext' or 'ciphertext_only' attack mode.")
            timeout = float(kwargs.get("timeout_sec", 30.0))
            if not math.isfinite(timeout) or not 0 < timeout <= 120:
                raise ValueError("Timeout must be greater than 0 and at most 120 seconds.")
            count = len(self.cipher.lang.normalize_letters(ciphertext))
            sizes = [n for n in (2, 3) if count >= (2 * n if mode == "ciphertext_only" else n)
                     and count % n == 0]
            metadata["compatible_sizes"] = sizes
            if not sizes:
                raise ValueError("Ciphertext letter count is incompatible with supported 2x2/3x3 blocks "
                                 "or is too short. Check the language and complete ciphertext.")
            # Warm the shared model once, so a cold load does not consume one size's share.
            try:
                _load_model(self.cipher.lang.code)
            except (OSError, ValueError) as exc:
                raise ValueError("Existing English/Turkish n-gram model is missing or invalid.") from exc
            deadline = start + timeout
            ranked = []
            results = {}
            for index, candidate_size in enumerate(sizes):
                remaining = max(1e-9, deadline - time.perf_counter())
                budget = remaining / (len(sizes) - index)
                options = {**kwargs, "block_size": candidate_size, "timeout_sec": budget}
                result = self._crack_single(ciphertext, **options)
                results[candidate_size] = result
                metadata["attempted_sizes"].append(candidate_size)
                summary = {"block_size": candidate_size, "budget_sec": budget,
                           "elapsed_ms": result.elapsed_ms,
                           "timed_out": result.metadata.get("timed_out", False),
                           "candidates_evaluated": result.metadata.get("candidates_evaluated", 0)}
                if "error" in result.metadata:
                    summary["error"] = result.metadata["error"]
                else:
                    candidates = result.metadata.get("top_candidates", [{"key": result.recovered_key}])
                    for candidate in candidates:
                        plaintext = self.cipher.decrypt(ciphertext, candidate["key"],
                                                        padding=kwargs.get("padding", True))
                        # Exactly the same normalized quadgram/trigram score for both sizes and modes.
                        score = self._plaintext_score(plaintext)
                        ranked.append({"block_size": candidate_size, "key": candidate["key"],
                                       "score": score, "preview": plaintext[:160]})
                    summary["score"] = round(max(row["score"] for row in ranked
                                                 if row["block_size"] == candidate_size), 5)
                metadata["size_results"].append(summary)
                metadata["timed_out"] |= summary["timed_out"]
            ranked.sort(key=lambda row: row["score"], reverse=True)
            if not ranked:
                errors = "; ".join(f"{row['block_size']}x{row['block_size']}: {row.get('error', 'no candidate')}"
                                   for row in metadata["size_results"])
                raise ValueError("No compatible size produced a candidate. " + errors)
            selected = ranked[0]
            selected_result = results[selected["block_size"]]
            # Keep the established per-attack diagnostics as well as automatic-size diagnostics.
            combined = {**selected_result.metadata, **metadata}
            combined["warning"] += " " + selected_result.metadata.get("warning", "")
            gap = ranked[0]["score"] - ranked[1]["score"] if len(ranked) > 1 else None
            size_scores = {row["block_size"]: max(c["score"] for c in ranked
                                                 if c["block_size"] == row["block_size"])
                           for row in ranked}
            ambiguous = [n for n, score in size_scores.items() if abs(score - selected["score"]) < 1e-5]
            if len(ambiguous) > 1:
                combined["warning"] += " Multiple matrix sizes fit equally well; the size is not uniquely determined."
            if gap is not None and abs(gap) < 1e-5:
                combined["warning"] += " Several keys have equal model scores; the original key is not uniquely established."
            if mode == "known_plaintext" and any("error" in row for row in metadata["size_results"]):
                combined["warning"] += " Failed known-pair recovery for another compatible size can reflect "
                combined["warning"] += "insufficient evidence, not proof that the size is impossible."
            combined.update({"block_size": selected["block_size"],
                             "estimated_block_size": selected["block_size"],
                             "ambiguous_sizes": ambiguous if len(ambiguous) > 1 else [],
                             "score_gap": None if gap is None else round(gap, 5),
                             "score": round(selected["score"], 5),
                             "candidates_evaluated": sum(row["candidates_evaluated"] for row in metadata["size_results"]),
                             "top_candidates": [{**row, "score": round(row["score"], 5)} for row in ranked[:5]]})
            plaintext = self.cipher.decrypt(ciphertext, selected["key"], padding=kwargs.get("padding", True))
            return AttackResult(plaintext, selected["key"], round((time.perf_counter() - start) * 1000, 3),
                                metadata=combined)
        except (ValueError, TypeError, OSError) as exc:
            metadata["error"] = str(exc)
            return AttackResult(None, elapsed_ms=round((time.perf_counter() - start) * 1000, 3), metadata=metadata)

    def _crack_single(self, ciphertext: str, **kwargs: Any) -> AttackResult:
        start = time.perf_counter()
        if "language" in kwargs:
            self.cipher = HillCipher(kwargs["language"])
        mode = kwargs.get("mode", "known_plaintext")
        if mode == "ciphertext_only":
            if kwargs.get("block_size", 2) == 3:
                return self._crack_ciphertext_only_3(ciphertext, kwargs, start)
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
