# User Guide

## 1. Local Setup

```bash
python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux / macOS:
source .venv/bin/activate

pip install -r requirements.txt
```

## 2. Running the Interactive Web App

```bash
streamlit run app.py
```

1. Select an **Algorithm** in the left sidebar (`1. Caesar` through `10. ElGamal`).
2. For classical ciphers (`1`–`5`) and XOR crib-dragging scoring (`6`), choose **English (26 letters)** or **Turkish (29 letters)** under **Language** in the sidebar.
3. Use the **Encrypt / Decrypt** tab to generate keys/keypairs and produce ciphertexts.
4. Switch to the **Cryptanalysis (Crack)** tab to run statistical, algebraic, or factorization attacks.

For `7. 2DES`, use the **Demo Key Bits (per key)** slider in **Encrypt / Decrypt** to adjust the reduced key-space size used by the educational Meet-in-the-Middle demo. Generate the two keys, encrypt a known plaintext and a target message with the same pair, then provide the known plaintext and its ciphertext in the **Cryptanalysis (Crack)** tab. The reduced keys make the demo searchable; this is not secure for real data.

For `8. AES (CBC)`, select a 128-, 192-, or 256-bit key in **Encrypt / Decrypt** (with an optional 16-byte hex IV to demonstrate IV reuse). In **Cryptanalysis (Crack)**, test CBC padding oracle (using a simulated oracle over the active key) and CBC IV reuse plaintext recovery.

## 3. Running Tests

```bash
python -m pytest
```

The test suite (`tests/`) covers round-trip encryption/decryption, edge-case validation, statistical recovery on held-out English and Turkish paragraphs, fresh-process isolation checks for cryptanalysis, and Streamlit `AppTest` UI workflows.

## 4. Reproducing Benchmarks

Run the reproducible multi-seed benchmark suite with:

```bash
python benchmarks/run_benchmarks.py
```

See [benchmarks/README.md](../benchmarks/README.md) for configuration options, baseline pairings, and generated CSV schemas.

## 5. Running via Docker

Build and start the Streamlit app from the repository root:

```bash
docker compose -f docker/docker-compose.yml up --build
```

Then open `http://localhost:8501`.

To run the test suite or benchmarks inside the container:

```bash
docker compose -f docker/docker-compose.yml --profile verify run --rm tests
docker compose -f docker/docker-compose.yml --profile verify run --rm benchmarks
```

## 6. Rebuilding Offline N-gram Models (Optional)

Prebuilt models (`data/substitution/en.json`, `data/substitution/tr.json`) are included in the repository so normal usage and tests work completely offline. To rebuild them from pinned Universal Dependencies r2.15 training splits (requires network access):

```bash
python data/substitution/build_models.py
```
