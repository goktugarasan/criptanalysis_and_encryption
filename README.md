# Cryptanalysis & Encryption Project

Implementation and cryptanalysis of 10 classical and modern cryptographic algorithms from scratch in Python, with an interactive Streamlit UI.

Currently implemented: Caesar, Vigenère, Monoalphabetic Substitution, RSA and ElGamal.
The other five algorithms in the menu are placeholders.

## Monoalphabetic Substitution

Select **3. Monoalphabetic Substitution** and English or Turkish in the sidebar.
The key is a permutation of the displayed plaintext alphabet: the first key letter
replaces its first letter, and so on. Every alphabet letter must occur exactly once,
without spaces. Lowercase keys are accepted using the selected language's casing.
Use **Generate Random Key** or enter your own key, then **Encrypt** or **Decrypt**.
Case, punctuation, numbers and characters outside the selected alphabet are preserved.

The cryptanalysis tab defaults to **N-gram Search**: frequency analysis supplies a
starting key, then multi-start simulated annealing and local improvement search for
better mappings using English/Turkish character trigrams, quadgrams and word boundaries.
Set the time limit (1–60 seconds) and number of restarts (1–50). The best candidate
found is returned even at timeout, along with its score and up to five candidate keys.
Higher scores indicate better model fit, not a probability of correctness. Search
can finish before the limit. A few hundred letters of natural language with spaces
usually provide more evidence; short text, unusual vocabulary and rare letters may
remain ambiguous. Neither complete plaintext recovery nor the original key is guaranteed.

**Frequency Analysis** remains available as a fast baseline. **Known Plaintext** derives
mappings from an aligned complete plaintext/ciphertext pair and confirms only letters
present in that pair; remaining key positions are estimates.
The recovered key uses the same plaintext-to-ciphertext format as encryption.
Offline models are included in `data/substitution`; no runtime downloads or new
dependencies are needed. Model sources, attribution, licenses and rebuild instructions
are in [data/substitution/README.md](data/substitution/README.md). The Turkish model
data is CC BY-NC-SA 4.0; the English model data is CC BY-SA 4.0.
Run `python -m pytest` for the test suite. Natural-language recovery tests use
separately written paragraphs, fixed random seeds and several substitution keys;
they check plaintext letter accuracy rather than unobservable parts of the key.

## Setup

```bash
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate
pip install -r requirements.txt
pytest 
streamlit run app.py
```
