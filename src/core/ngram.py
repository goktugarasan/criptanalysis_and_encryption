"""Shared offline character n-gram model loading and normalization utilities."""
from __future__ import annotations

import json
import math
from functools import lru_cache
from pathlib import Path

from core.languages import LanguageConfig, get_language


def normalize_for_model(text: str, language: LanguageConfig) -> str:
    """Normalize text for 3/4-gram scoring with collapsed word boundaries."""
    mapping = dict(zip(language.lower, language.upper))
    letters = set(language.upper)
    # Word boundaries carry useful evidence; punctuation and digits become boundaries.
    return " " + " ".join(
        "".join(ch if ch in letters else mapping.get(ch, " ") for ch in text).split()
    ) + " "


@lru_cache(maxsize=2)
def load_model(language: str) -> tuple[list[float], int]:
    """Load and cache the interpolated log-probability 4-gram table for a language."""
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
