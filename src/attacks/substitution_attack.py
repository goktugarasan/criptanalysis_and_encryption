import json
import math
import random
import time
from collections import Counter
from functools import lru_cache
from itertools import combinations
from pathlib import Path
from typing import Any

from ciphers.substitution import SubstitutionCipher
from core.base_attacker import AttackResult, BaseAttacker
from core.languages import LanguageConfig, get_language


def _normalize_for_model(text: str, language: LanguageConfig) -> str:
    mapping = dict(zip(language.lower, language.upper))
    letters = set(language.upper)
    # Word boundaries carry useful evidence; punctuation and digits become boundaries.
    return " " + " ".join("".join(
        ch if ch in letters else mapping.get(ch, " ") for ch in text
    ).split()) + " "


@lru_cache(maxsize=2)
def _load_model(language: str) -> tuple[list[float], int]:
    alphabet = get_language(language).upper + " "
    size = len(alphabet)
    path = Path(__file__).resolve().parents[2] / "data" / "substitution" / f"{language}.json"
    raw = json.loads(path.read_text(encoding="utf-8"))
    indices = {ch: i for i, ch in enumerate(alphabet)}
    # Interpolate trigrams and quadgrams, including backoff for unseen quadgrams.
    tri = raw["counts"]["3"]
    quad = raw["counts"]["4"]
    tri_total = sum(tri.values())
    quad_total = sum(quad.values())
    tri_floor = math.log(0.1 / tri_total)
    quad_floor = math.log(0.1 / quad_total)
    table = [quad_floor + 0.35 * tri_floor] * (size ** 4)
    for gram, count in tri.items():
        a, b, c = (indices[ch] for ch in gram)
        score = quad_floor + 0.35 * math.log(count / tri_total)
        base = (a * size + b) * size + c
        for first in range(size):
            table[first * size ** 3 + base] = score
    for gram, count in quad.items():
        code = 0
        for ch in gram:
            code = code * size + indices[ch]
        table[code] = math.log(count / quad_total) + 0.35 * math.log(
            max(0.1, tri.get(gram[1:], 0)) / tri_total
        )
    return table, size


class _SubstitutionSearch:
    def __init__(self, text: str, language: LanguageConfig) -> None:
        self.table, self.size = _load_model(language.code)
        alphabet = language.upper + " "
        indices = {ch: i for i, ch in enumerate(alphabet)}
        normalized = _normalize_for_model(text, language)
        # Pad short inputs so scoring remains defined; recovery is still ambiguous.
        normalized = normalized.ljust(4)
        counts = Counter(normalized[i:i + 4] for i in range(len(normalized) - 3))
        self.terms = [(tuple(indices[ch] for ch in gram), count) for gram, count in counts.items()]
        self.weight = sum(counts.values())
        self.pairs = list(combinations(range(self.size - 1), 2))
        powers = [self.size ** 3, self.size ** 2, self.size, 1]
        coefficients = []
        for gram, _ in self.terms:
            row = [0] * (self.size - 1)
            for letter, power in zip(gram, powers):
                if letter < self.size - 1:
                    row[letter] += power
            coefficients.append(row)
        self.affected = {
            (a, b): [(i, row[a] - row[b], self.terms[i][1])
                     for i, row in enumerate(coefficients) if row[a] != row[b]]
            for a, b in self.pairs
        }

    def codes(self, key: list[int]) -> list[int]:
        codes = []
        for gram, _ in self.terms:
            code = 0
            for ch in gram:
                code = code * self.size + key[ch]
            codes.append(code)
        return codes

    def score(self, key: list[int]) -> float:
        return sum(self.table[code] * term[1] for code, term in zip(self.codes(key), self.terms))

    def delta(self, codes: list[int], key: list[int], a: int, b: int) -> float:
        difference = key[b] - key[a]
        table = self.table
        return sum((table[codes[i] + difference * coefficient] - table[codes[i]]) * count
                   for i, coefficient, count in self.affected[a, b])

    def swap(self, codes: list[int], key: list[int], a: int, b: int) -> None:
        difference = key[b] - key[a]
        for i, coefficient, _ in self.affected[a, b]:
            codes[i] += difference * coefficient
        key[a], key[b] = key[b], key[a]

    def solve(self, initial: list[int], *, restarts: int, iterations: int,
              deadline: float, seed: int | None) -> dict:
        rng = random.Random(seed)
        candidates: dict[tuple[int, ...], float] = {tuple(initial): self.score(initial)}
        best = initial[:]
        best_score = candidates[tuple(initial)]
        completed = steps = 0
        timed_out = False
        for restart in range(restarts):
            if time.perf_counter() >= deadline:
                timed_out = True
                break
            key = initial[:] if restart == 0 else best[:]
            for _ in range(0 if restart == 0 else 3 + restart % 8):
                a, b = rng.choice(self.pairs)
                key[a], key[b] = key[b], key[a]
            codes = self.codes(key)
            score = self.score(key)
            local_best, local_score = key[:], score
            for step in range(iterations):
                if step % 128 == 0 and time.perf_counter() >= deadline:
                    timed_out = True
                    break
                a, b = rng.choice(self.pairs)
                delta = self.delta(codes, key, a, b)
                temperature = 12.0 * (0.02 ** (step / max(1, iterations - 1)))
                if delta >= 0 or rng.random() < math.exp(delta / temperature):
                    self.swap(codes, key, a, b)
                    score += delta
                    if score > local_score:
                        local_best, local_score = key[:], score
                steps += 1
            # Deterministic best-improvement polishing of this restart's best state.
            key = local_best
            codes = self.codes(key)
            for _ in range(20):
                if time.perf_counter() >= deadline:
                    timed_out = True
                    break
                improvement, pair = 0.0, None
                for a, b in self.pairs:
                    delta = self.delta(codes, key, a, b)
                    if delta > improvement + 1e-9:
                        improvement, pair = delta, (a, b)
                if pair is None:
                    break
                self.swap(codes, key, *pair)
            score = self.score(key)
            candidates[tuple(key)] = score
            if score > best_score:
                best, best_score = key[:], score
            completed += not timed_out
            if timed_out:
                break
        ranked = sorted(candidates.items(), key=lambda item: item[1], reverse=True)
        return {"candidates": ranked[:5], "restarts_completed": completed,
                "iterations_completed": steps, "timed_out": timed_out,
                "initial_score": self.score(initial) / self.weight}


class SubstitutionAttacker(BaseAttacker):
    name = "N-gram Simulated Annealing / Frequency Analysis / Known Plaintext"
    target_cipher = "Monoalphabetic Substitution"

    def __init__(self, language: str = "en") -> None:
        self.lang = get_language(language)
        self.cipher = SubstitutionCipher(language)

    def crack(self, ciphertext: str, **kwargs: Any) -> AttackResult:
        if "language" in kwargs:
            self.lang = get_language(kwargs["language"])
            self.cipher = SubstitutionCipher(self.lang.code)
        start = time.perf_counter()
        mode = kwargs.get("mode", "annealing")
        if mode not in ("annealing", "frequency", "known_plaintext"):
            raise ValueError("Use 'annealing', 'frequency' or 'known_plaintext' attack mode.")
        if mode == "annealing":
            timeout = float(kwargs.get("timeout_sec", 10.0))
            restarts = kwargs.get("restarts", 12)
            iterations = kwargs.get("iterations", 12000)
            if not math.isfinite(timeout) or not 0 < timeout <= 120:
                raise ValueError("Search timeout must be between 0 (exclusive) and 120 seconds.")
            if not isinstance(restarts, int) or not 1 <= restarts <= 100:
                raise ValueError("Restarts must be an integer between 1 and 100.")
            if not isinstance(iterations, int) or not 1 <= iterations <= 100000:
                raise ValueError("Iterations must be an integer between 1 and 100000.")
        counts = Counter(self.lang.normalize_letters(ciphertext))
        if not counts:
            return AttackResult(None, metadata={"error": "No valid alphabet letters found."})

        alphabet = self.lang.upper
        mapping: dict[str, str] = {}  # plaintext -> ciphertext
        if mode == "known_plaintext":
            known = kwargs.get("known_plaintext", "")
            if not isinstance(known, str) or len(known) != len(ciphertext):
                raise ValueError("Known plaintext must align with the entire ciphertext (same length).")
            for plain, encrypted in zip(known, ciphertext):
                p = self.lang.normalize_letters(plain)
                c = self.lang.normalize_letters(encrypted)
                if bool(p) != bool(c) or (not p and plain != encrypted):
                    raise ValueError("Known plaintext and ciphertext have incompatible characters.")
                if not p:
                    continue
                p, c = p[0], c[0]
                if ((p in mapping and mapping[p] != c)
                        or (c in mapping.values() and mapping.get(p) != c)):
                    raise ValueError("Known plaintext contradicts a one-to-one substitution.")
                mapping[p] = c

        confirmed = len(mapping)
        expected = sorted(alphabet, key=lambda ch: self.lang.frequencies[ch], reverse=True)
        observed = sorted(alphabet, key=lambda ch: counts[ch], reverse=True)
        for plain, encrypted in zip(
            [ch for ch in expected if ch not in mapping],
            [ch for ch in observed if ch not in mapping.values()],
        ):
            mapping[plain] = encrypted
        key = "".join(mapping[ch] for ch in alphabet)
        search_metadata = {}
        if mode == "annealing":
            try:
                search = _SubstitutionSearch(ciphertext, self.lang)
            except (OSError, ValueError) as exc:
                raise ValueError("Substitution language model is missing or invalid. "
                                 "Restore data/substitution or rebuild it using "
                                 "data/substitution/build_models.py.") from exc
            # Search uses the inverse mapping, ciphertext -> plaintext; space is fixed.
            initial = [key.index(ch) for ch in alphabet] + [len(alphabet)]
            outcome = search.solve(initial, restarts=restarts, iterations=iterations,
                                   deadline=start + timeout, seed=kwargs.get("seed"))
            candidates = []
            for inverse, score in outcome.pop("candidates"):
                candidate_key = "".join(alphabet[inverse.index(i)] for i in range(len(alphabet)))
                candidates.append({"key": candidate_key, "score": round(score / search.weight, 5),
                                   "preview": self.cipher.decrypt(ciphertext, candidate_key)[:160]})
            key = candidates[0]["key"]
            search_metadata = {**outcome, "score": candidates[0]["score"],
                               "top_candidates": candidates, "restarts_requested": restarts,
                               "timeout_sec": timeout}
        return AttackResult(
            recovered_plaintext=self.cipher.decrypt(ciphertext, key),
            recovered_key=key,
            elapsed_ms=round((time.perf_counter() - start) * 1000, 3),
            metadata={
                **search_metadata,
                "mode": mode,
                "language": self.lang.name,
                "confirmed_mappings": confirmed,
                "key_fully_confirmed": confirmed == len(alphabet),
                "warning": (
                    "Statistical recovery is an estimate, not proof of the original key. "
                    "Short texts and rare or absent letters may remain ambiguous."
                ),
                "frequency_table": [
                    {"cipher_letter": ch, "count": counts[ch],
                     "observed_percent": round(100 * counts[ch] / sum(counts.values()), 2),
                     "estimated_plain_letter": alphabet[key.index(ch)]}
                    for ch in observed
                ],
            },
        )
