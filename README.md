# Cryptanalysis & Encryption Project

Implementation and cryptanalysis of 10 classical and modern cryptographic algorithms from scratch in Python, with an interactive Streamlit UI.

Currently implemented: Caesar, Vigenère, Monoalphabetic Substitution, Hill Cipher, RSA and ElGamal.
The other four algorithms in the menu are placeholders.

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

## Hill Cipher

Select **4. Hill Cipher**, choose English (modulo 26) or Turkish (modulo 29),
then select a 2x2 or 3x3 block size. Enter an integer JSON key matrix, e.g.
`[[3,3],[2,5]]`, or use **Generate Random Key**. The determinant must be
coprime to the alphabet size. Values are reduced modulo that size. Matrix rows
multiply column vectors: `C = K * P (mod N)`, using A=0 and the displayed alphabet.
Encryption/decryption and modular inversion use exact integer arithmetic.
Case, punctuation and characters outside the selected alphabet are preserved;
only alphabet letters advance the block position.

**Use reversible padding** is enabled by default. Encryption appends between 1
and the block size letters, even for an already aligned message. A padding count
`r` is represented by alphabet index `r`, repeated `r` times before encryption.
These extra ciphertext letters appear as uppercase letters at the end. Decryption
validates and removes exactly that padding, preserving legitimate trailing letters.
This is a project-specific alphabet padding convention, not standard Hill X-padding
or byte-based PKCS#7. Keep the padding setting consistent across encryption,
decryption and attack. Disable it for textbook examples or raw aligned ciphertext:
with English key `[[3,3],[2,5]]`, `HELP` encrypts to `HIAT` without padding.
Without padding, letter counts must be multiples of the block size. Inputs with
no selected-alphabet letters are returned unchanged. Padding does not authenticate a message.

The **Cryptanalysis** tab offers **Known Plaintext** (the default, supporting
2x2 and 3x3) and **Ciphertext Only (2x2)**.

For **Known Plaintext**, provide a known
plaintext and its matching ciphertext encrypted with the same key, both starting
at the same block boundary. Leave the matching ciphertext field blank when the
known plaintext is a prefix of **Ciphertext to Crack**. At least 4 known letters
for 2x2, or 9 for 3x3, are necessary; the known blocks must also have full rank.
Extra complete blocks are used and incomplete final known blocks are ignored.
For a simple demonstration, encrypt `HELP` (2x2) or `BAAABAAAB` (3x3) to get
a known pair, then attack another message encrypted with that key.

The attack solves `P_block^T * K^T = C_block^T` using modular Gaussian elimination.
For English it solves modulo 2 and 13 separately and combines the answers using
the Chinese Remainder Theorem; ordinary field elimination modulo 26 is invalid.
For Turkish it solves directly modulo 29. Results include the recovered matrix,
plaintext, runtime and number of known blocks used. Insufficient, dependent or
inconsistent known blocks produce an explanatory error. This attack requires
known plaintext.

**Ciphertext Only (2x2)** accepts only the target ciphertext, language, block size
and padding setting; it does not use the encryption key, known plaintext, or
Streamlit session keys. It enumerates possible primitive decryption-matrix rows,
ranks their decoded letters using the selected language's letter frequencies,
and combines the highest-ranked rows into invertible 2x2 decryption matrices.
Each candidate is checked for the selected padding convention and scored using
the existing English/Turkish trigram/quadgram models and preserved word boundaries.
The inverse of the best decryption matrix is returned as the encryption key,
in the same format accepted by **Encrypt / Decrypt**. No model files or other
algorithm implementations are changed, and no downloads are needed.

Set **Hill Candidate Rows** (16–128, default 64) to control the row shortlist and
**Hill Attack Timeout** (1–60 seconds, default 10) to bound the search. Candidate
generation/scoring checks the deadline periodically; initialization and final
formatting can add some overhead. On timeout, the best scored candidate so far
is returned, or an error if no candidate was scored. Results include up to five
candidate matrices, n-gram score, runtime and scored-matrix count. Scores are model
fit values, not confidence percentages. The API uses `mode="ciphertext_only"`,
`row_candidates` and `timeout_sec`; omitting `mode` preserves known-plaintext behavior.

This is a statistical row-pruned search, not exhaustive enumeration of all Hill
keys: the true decryption rows may fall outside the shortlist. Increasing the
breadth can help. Several hundred natural-language letters with spaces generally
provide better evidence; short, repetitive or unusual text can remain ambiguous.
At least four alphabet letters and an even letter count are required. Choose the
correct language and padding setting and preserve the starting block alignment.
Ciphertext-only 3x3 search is intentionally unsupported because of its much larger
search space; use the existing known-plaintext attack for 3x3 matrices.

Implementation follows the existing layout: `src/ciphers/hill.py`,
`src/attacks/hill_attack.py`, `tests/test_hill.py`, and integration in `app.py`.
No extra folders or dependencies are required.

## Setup

```bash
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate
pip install -r requirements.txt
pytest 
streamlit run app.py
```
