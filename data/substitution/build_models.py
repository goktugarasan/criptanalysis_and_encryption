"""Rebuild offline substitution models from pinned UD training splits.

Run from the repository root: python data/substitution/build_models.py
Only this maintenance script uses the network; the app and tests work offline.
"""
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from core.languages import get_language
from core.ngram import normalize_for_model as _normalize_for_model

SOURCES = {
    "en": ("UD_English-EWT", "en_ewt", "CC BY-SA 4.0"),
    "tr": ("UD_Turkish-IMST", "tr_imst", "CC BY-NC-SA 4.0"),
}


def main() -> None:
    destination = ROOT / "data" / "substitution"
    destination.mkdir(parents=True, exist_ok=True)
    for language, (repository, prefix, license_name) in SOURCES.items():
        base = f"https://raw.githubusercontent.com/UniversalDependencies/{repository}/r2.15"
        url = f"{base}/{prefix}-ud-train.conllu"
        with urlopen(url, timeout=60) as response:
            raw = response.read()
        counts = {3: Counter(), 4: Counter()}
        sentences = 0
        for line in raw.decode("utf-8").splitlines():
            if not line.startswith("# text = "):
                continue
            text = _normalize_for_model(line[len("# text = "):], get_language(language))
            for n, counter in counts.items():
                counter.update(text[i:i + n] for i in range(len(text) - n + 1))
            sentences += 1
        model = {
            "language": language, "source": url, "license": license_name,
            "sha256": hashlib.sha256(raw).hexdigest(), "sentences": sentences,
            "counts": {str(n): dict(sorted(c.items())) for n, c in counts.items()},
        }
        (destination / f"{language}.json").write_text(
            json.dumps(model, ensure_ascii=False, separators=(",", ":")), encoding="utf-8",
        )
        with urlopen(f"{base}/LICENSE.txt", timeout=60) as response:
            (destination / f"LICENSE-{language}.txt").write_bytes(response.read())
        print(f"{language}: {sentences} sentences, {len(counts[4])} quadgrams")


if __name__ == "__main__":
    main()
