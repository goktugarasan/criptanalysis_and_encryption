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

The **Cryptanalysis** tab offers **Known Plaintext** (the default) and
**Ciphertext Only**, both supporting automatic 2x2/3x3 size detection.
Encryption/decryption still uses the manual matrix-size selector. Cryptanalysis
does not read that selector, the encryption key, or encryption-session state.
Its separate **Ciphertext uses reversible padding** checkbox describes the target;
select the correct language and preserve the original starting block alignment.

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

**Automatic size detection:** alphabet-letter counts determine compatible sizes,
not a unique size. Ciphertext-only requires at least 4 letters for 2x2 or 6 for
3x3, divisible by the candidate block size. Count the complete ciphertext,
including encrypted padding. When both sizes are compatible, both are attempted.
The remaining total timeout is divided among the remaining size attempts; an early
finish frees unused time for later attempts. A timed-out size does not suppress
the other attempt. The same mean quadgram/trigram score, excluding candidate
padding and retaining word boundaries, ranks plaintexts across sizes.
Known Plaintext tries compatible sizes using the supplied pairs and checks modular
rank/consistency. Multiple mathematically valid sizes can remain indistinguishable
(e.g. identity encryption without padding); equal-score sizes are explicitly
reported. An insufficient known pair does not rule out the untested size.

**Ciphertext Only** enumerates primitive decryption-matrix rows and ranks their
decoded letters by single-letter log-likelihood. The existing fast 2x2 row-pair
search is retained. For 3x3 it enumerates at most `N^3` rows, keeps the best
shortlist, and forms promising ordered row pairs using bigram scores marginalized
from the existing trigram counts. Pair rank is checked over every prime factor
of the modulus using the cross product. A beam of at most `max(32, 2*breadth)`
pairs is extended with third rows; determinant and padding checks filter full
matrices before full-text trigram/quadgram scoring. This does not enumerate the
`N^9` full 3x3 matrix key space. No model data or other algorithms are modified.
The inverse of the selected decryption matrix is returned as the encryption key,
in the same format accepted by **Encrypt / Decrypt**.

Set **Hill Candidate Rows** (16–128, default 64) to control the row shortlist and
**Hill Attack Timeout** (1–60 seconds total, default 10) to bound the search. Candidate
generation/scoring checks the deadline periodically; initialization and final
formatting can add some overhead. On timeout, the best scored candidate so far
is returned, or an error if no candidate was scored. Results include estimated
matrix size, up to five ranked keys with their sizes, normalized n-gram score,
runtime, per-size budgets/results, scored-matrix counts and timeout/uncertainty
messages. Scores are model-fit values, not confidence percentages. The API uses
`mode="ciphertext_only"`, `row_candidates` and `timeout_sec`; omitting `mode`
retains Known Plaintext. Omitting `block_size` (or using `"auto"`) tries compatible
sizes. Explicit `block_size=2` or `3` remains supported for callers and benchmarks.

This is a statistical row-pruned search, not exhaustive enumeration of all Hill
keys: the true decryption rows or 3x3 row pair may fall outside the shortlist/beam. Increasing the
breadth can help. Several hundred natural-language letters with spaces generally
provide better evidence; short, repetitive or unusual text can remain ambiguous.
Wrong keys or sizes can win statistical ranking, especially on short texts.
Returning a candidate does not prove success. The timeout includes initialization
and is checked periodically, so small overruns are possible. Very short budgets
may expire during row generation, before any full matrix has been scored.

Hill tests measure short/long natural-text recovery in both languages with three
independently generated, reproducible random keys per size, padding on/off, and
ciphertext lengths divisible by 6 (compatible with both sizes). Long fixtures have
recovery assertions; short fixtures record failures without asserting universal
success. Tests also cover known-pair size ambiguity, fair timeout allocation,
partial results on timeout, deliberately incorrect short-text ranking, and fresh
Python subprocesses that receive no plaintext, encryption key or matrix size.
No separate test module or dependency was added. New standard-library imports
serve bounded row/pair selection (`heapq.nlargest`), row enumeration
(`itertools.product`), read-only model access (`json`, `pathlib.Path`) and model
caching (`functools.lru_cache`); tests use `random` for seeded keys and
`subprocess`/`sys`/`pathlib` for process isolation.

Measured local examples (10-second total limit, 64 rows, seeds 11/37/89): all
48 short/long paragraph cases recovered exact plaintext, size and key; mean
letter accuracy was 100%, with no timeouts. Each size/language has 12 cases
(three keys, two lengths, padding on/off); every ciphertext is divisible by 6.
These are two held-out source paragraphs and short prefixes, not a broad corpus
benchmark or a recovery guarantee. Times below are medians over six cases each.

| Language / true size | Short median | Long median | Range across both lengths |
| --- | ---: | ---: | ---: |
| English / 2x2 | 0.205 s | 0.851 s | 0.118-1.323 s |
| English / 3x3 | 0.192 s | 0.776 s | 0.119-1.130 s |
| Turkish / 2x2 | 0.334 s | 1.444 s | 0.174-2.219 s |
| Turkish / 3x3 | 0.371 s | 1.398 s | 0.206-2.078 s |

Separate very-short examples (`See you soon.` / `İyi akşamlar.`, two keys per
language/size, padding on) were substantially weaker: exact plaintext 4/8,
size 4/8, original key 3/8, mean letter accuracy 51.14%, runtimes 0.040-0.126 s.
All four true-3x3 cases failed: one produced no candidate and three selected
2x2 incorrectly. One English 2x2 case recovered the plaintext but a different
equally scoring key. Insufficient independent evidence can leave the original
key unidentifiable even when the plaintext looks correct. These failures are
reported explicitly, and equal-score keys/sizes trigger uncertainty messages.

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
