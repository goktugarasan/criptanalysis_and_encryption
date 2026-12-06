import json
import sys
from pathlib import Path

import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from attacks.aes_attack import AESAttacker
from attacks.caesar_attack import CaesarAttacker
from attacks.columnar_transposition_attack import ColumnarTranspositionAttacker
from attacks.elgamal_attack import ElGamalAttacker
from attacks.hill_attack import HillAttacker
from attacks.rsa_attack import RSAAttacker
from attacks.substitution_attack import SubstitutionAttacker
from attacks.two_des_attack import TwoDESAttacker
from attacks.vigenere_attack import VigenereAttacker
from attacks.xor_attack import XORAttacker
from ciphers.aes import AESCipher
from ciphers.caesar import CaesarCipher
from ciphers.columnar_transposition import ColumnarTranspositionCipher
from ciphers.elgamal import ElGamalCipher
from ciphers.hill import HillCipher
from ciphers.rsa import RSACipher
from ciphers.substitution import SubstitutionCipher
from ciphers.two_des import TwoDESCipher
from ciphers.vigenere import VigenereCipher
from ciphers.xor import XORCipher

st.set_page_config(
    page_title="Cryptanalysis & Encryption Lab",
    page_icon="🔐",
    layout="wide",
)

ALGORITHMS = [
    "1. Caesar",
    "2. Vigenère",
    "3. Monoalphabetic Substitution",
    "4. Hill Cipher",
    "5. Columnar Transposition",
    "6. XOR / Stream Cipher",
    "7. 2DES",
    "8. AES (CBC)",
    "9. RSA",
    "10. ElGamal",
]

UNIMPLEMENTED_ALGORITHMS: set[str] = set()
CLASSICAL_ALGORITHMS = set(ALGORITHMS[:5])

LANGUAGE_OPTIONS = {
    "English (26 letters)": "en",
    "Turkish (29 letters)": "tr",
}


def _render_crypto_result(
    action: str | None,
    output: str | None,
    error: str | None,
    *,
    code_language: str = "text",
) -> None:
    """Render full-width encryption/decryption output or error consistently."""
    if error:
        st.error(error)
        return
    if output is None or action is None:
        return

    st.success(f"{action} complete.")
    label = "Ciphertext Output" if action == "Encryption" else "Plaintext Output"
    st.caption(label)
    st.code(output, language=code_language)


def _render_attack_error(result) -> bool:
    """Display standardized timeout/error banner when an attack fails.

    Returns True if an error banner was rendered (caller should stop rendering).
    """
    if "error" not in result.metadata:
        return False

    if result.metadata.get("timed_out"):
        st.warning(f"Time limit reached: {result.metadata['error']}")
    else:
        st.error(result.metadata["error"])
    return True


def _render_attack_advisories(result, *, short_text: bool = False) -> None:
    """Render standardized warning and timeout advisories for completed attacks."""
    warning_msg = result.metadata.get("warning")
    if warning_msg:
        st.warning(warning_msg)
    if result.metadata.get("timed_out"):
        st.warning("Time limit reached before exhaustive completion; showing the best candidate found so far.")
    if short_text:
        st.warning("Short input (< 100 letters): multiple keys may produce plausible text.")


def _render_recovered_plaintext(text: str | bytes | None) -> None:
    """Render recovered plaintext consistently across all cryptanalysis tabs."""
    if text is None:
        return
    display_text = text.decode("utf-8", errors="replace") if isinstance(text, bytes) else text
    st.text_area("Recovered Plaintext", display_text, height=140)


def _ensure_two_des_keys(cipher: TwoDESCipher, key_bits: int, *, force: bool = False) -> None:
    if (
        force
        or "two_des_key1" not in st.session_state
        or st.session_state.get("two_des_key_bits_used") != key_bits
    ):
        st.session_state["two_des_key1"], st.session_state["two_des_key2"] = (
            cipher.generate_keypair(key_bits)
        )
        st.session_state["two_des_key_bits_used"] = key_bits


def _ensure_aes_key(cipher: AESCipher, key_bits: int, *, force: bool = False) -> None:
    if (
        force
        or "aes_key" not in st.session_state
        or st.session_state.get("aes_key_bits_used") != key_bits
    ):
        st.session_state["aes_key"] = cipher.generate_key(key_bits)
        st.session_state["aes_key_bits_used"] = key_bits


def _make_aes_padding_oracle(key: str):
    oracle_cipher = AESCipher()

    def oracle(candidate: bytes) -> bool:
        try:
            oracle_cipher.decrypt_bytes(candidate, key)
            return True
        except ValueError:
            return False

    return oracle


def _ensure_rsa_keys(cipher: RSACipher, bits: int, close_primes: bool, *, force: bool = False) -> None:
    if (
        force
        or "rsa_pub" not in st.session_state
        or st.session_state.get("rsa_bits_used") != bits
        or st.session_state.get("rsa_close_primes_used") != close_primes
    ):
        pub, priv = cipher.generate_keypair(bits=bits, close_primes=close_primes)
        st.session_state["rsa_pub"] = pub
        st.session_state["rsa_priv"] = priv
        st.session_state["rsa_bits_used"] = bits
        st.session_state["rsa_close_primes_used"] = close_primes


def _ensure_elgamal_keys(cipher: ElGamalCipher, bits: int, *, force: bool = False) -> None:
    if (
        force
        or "elgamal_pub" not in st.session_state
        or st.session_state.get("elgamal_bits_used") != bits
    ):
        pub, priv = cipher.generate_keypair(bits=bits)
        st.session_state["elgamal_pub"] = pub
        st.session_state["elgamal_priv"] = priv
        st.session_state["elgamal_bits_used"] = bits


st.title("🔐 Cryptanalysis & Encryption Lab")

st.sidebar.header("Settings")
selected_algo = st.sidebar.selectbox("Algorithm:", ALGORITHMS)

if selected_algo in CLASSICAL_ALGORITHMS:
    selected_lang_label = st.sidebar.selectbox(
        "Language (Classical Ciphers):",
        list(LANGUAGE_OPTIONS.keys()),
    )
    lang_code = LANGUAGE_OPTIONS[selected_lang_label]
else:
    lang_code = "en"  # Unused by modern byte-level algorithms

two_des_key_bits = st.session_state.get("two_des_key_bits", 8)

tab_crypto, tab_attack = st.tabs(["Encrypt / Decrypt", "Cryptanalysis (Crack)"])

# ---------------------------------------------------------------------------
# Tab 1: Encrypt / Decrypt
# ---------------------------------------------------------------------------
with tab_crypto:
    st.subheader(f"{selected_algo} — Encrypt / Decrypt")

    if selected_algo in UNIMPLEMENTED_ALGORITHMS:
        st.info(f"{selected_algo} is not implemented yet. Select another algorithm in the sidebar to continue.")
    else:
        plaintext = st.text_area("Input Text", placeholder="Enter plaintext or ciphertext...")

        crypto_action: str | None = None
        crypto_output: str | None = None
        crypto_error: str | None = None
        output_code_lang = "text"

        if selected_algo == "1. Caesar":
            cipher = CaesarCipher(language=lang_code)
            key = st.text_input("Key", placeholder="Enter integer shift (e.g., 3)...")
            st.caption(
                f"Shift is reduced modulo {cipher.lang.alphabet_size}. "
                "Leaving Key blank defaults to shift 0."
            )
            col1, col2 = st.columns(2)
            with col1:
                if st.button("Encrypt", use_container_width=True):
                    try:
                        shift = int(key) if key.strip() else 0
                    except ValueError:
                        crypto_error = "Key must be an integer (e.g., 3)."
                    else:
                        try:
                            crypto_action = "Encryption"
                            crypto_output = cipher.encrypt(plaintext, shift)
                        except ValueError as exc:
                            crypto_error = f"Encryption failed: {exc}"
            with col2:
                if st.button("Decrypt", use_container_width=True):
                    try:
                        shift = int(key) if key.strip() else 0
                    except ValueError:
                        crypto_error = "Key must be an integer (e.g., 3)."
                    else:
                        try:
                            crypto_action = "Decryption"
                            crypto_output = cipher.decrypt(plaintext, shift)
                        except ValueError as exc:
                            crypto_error = f"Decryption failed: {exc}"

        elif selected_algo == "2. Vigenère":
            cipher = VigenereCipher(language=lang_code)
            key = st.text_input("Key", placeholder="Enter alphabetic keyword (e.g., SECRET)...")
            st.caption(f"Only {cipher.lang.name} alphabet letters are used from the keyword.")
            col1, col2 = st.columns(2)
            with col1:
                if st.button("Encrypt", use_container_width=True):
                    try:
                        crypto_action = "Encryption"
                        crypto_output = cipher.encrypt(plaintext, key)
                    except ValueError as exc:
                        crypto_error = f"Encryption failed: {exc}"
            with col2:
                if st.button("Decrypt", use_container_width=True):
                    try:
                        crypto_action = "Decryption"
                        crypto_output = cipher.decrypt(plaintext, key)
                    except ValueError as exc:
                        crypto_error = f"Decryption failed: {exc}"

        elif selected_algo == "3. Monoalphabetic Substitution":
            cipher = SubstitutionCipher(language=lang_code)
            key_widget = f"substitution_key_{lang_code}"
            if st.button("Generate Random Key"):
                st.session_state[key_widget] = cipher.generate_key()
            key = st.text_input("Key", key=key_widget, placeholder="Enter full alphabet permutation...")
            st.caption(f"Plain alphabet: {cipher.lang.upper}")
            col1, col2 = st.columns(2)
            with col1:
                if st.button("Encrypt", use_container_width=True):
                    try:
                        crypto_action = "Encryption"
                        crypto_output = cipher.encrypt(plaintext, key)
                    except ValueError as exc:
                        crypto_error = f"Encryption failed: {exc}"
            with col2:
                if st.button("Decrypt", use_container_width=True):
                    try:
                        crypto_action = "Decryption"
                        crypto_output = cipher.decrypt(plaintext, key)
                    except ValueError as exc:
                        crypto_error = f"Decryption failed: {exc}"

        elif selected_algo == "4. Hill Cipher":
            cipher = HillCipher(language=lang_code)
            hill_size = st.selectbox("Matrix / Block Size", [2, 3])
            key_widget = f"hill_key_{lang_code}_{hill_size}"
            example = [[3, 3], [2, 5]] if hill_size == 2 else [[6, 24, 1], [13, 16, 10], [20, 17, 15]]
            if key_widget not in st.session_state:
                st.session_state[key_widget] = json.dumps(example)
            if st.button("Generate Random Key"):
                st.session_state[key_widget] = json.dumps(cipher.generate_key(hill_size))
            key = st.text_input("Key Matrix (JSON)", key=key_widget)
            st.caption(
                f"Alphabet: {cipher.lang.upper} (A=0). Matrix determinant must be coprime to "
                f"{cipher.lang.alphabet_size}."
            )
            hill_padding = st.checkbox("Use reversible padding", value=True)
            st.caption(
                "Padding appends 1 to block-size uppercase letters and removes them on decryption. "
                "Use the same padding setting across encryption, decryption, and cryptanalysis."
            )
            col1, col2 = st.columns(2)
            with col1:
                if st.button("Encrypt", use_container_width=True):
                    try:
                        matrix = cipher.parse_key(key)
                        if len(matrix) != hill_size:
                            raise ValueError("Key matrix must match the selected block size.")
                        crypto_action = "Encryption"
                        crypto_output = cipher.encrypt(plaintext, matrix, padding=hill_padding)
                    except ValueError as exc:
                        crypto_error = f"Encryption failed: {exc}"
            with col2:
                if st.button("Decrypt", use_container_width=True):
                    try:
                        matrix = cipher.parse_key(key)
                        if len(matrix) != hill_size:
                            raise ValueError("Key matrix must match the selected block size.")
                        crypto_action = "Decryption"
                        crypto_output = cipher.decrypt(plaintext, matrix, padding=hill_padding)
                    except ValueError as exc:
                        crypto_error = f"Decryption failed: {exc}"

        elif selected_algo == "5. Columnar Transposition":
            cipher = ColumnarTranspositionCipher(language=lang_code)
            key = st.text_input("Keyword", placeholder="Enter a keyword (e.g., ZEBRAS)...")
            st.caption("Repeated keyword letters are ordered from left to right. Punctuation stays in place.")
            col1, col2 = st.columns(2)
            with col1:
                if st.button("Encrypt", use_container_width=True):
                    try:
                        crypto_action = "Encryption"
                        crypto_output = cipher.encrypt(plaintext, key)
                    except ValueError as exc:
                        crypto_error = f"Encryption failed: {exc}"
            with col2:
                if st.button("Decrypt", use_container_width=True):
                    try:
                        crypto_action = "Decryption"
                        crypto_output = cipher.decrypt(plaintext, key)
                    except ValueError as exc:
                        crypto_error = f"Decryption failed: {exc}"

        elif selected_algo == "6. XOR / Stream Cipher":
            cipher = XORCipher()
            stream_length = st.number_input(
                "Keystream Length (bytes)",
                min_value=1,
                value=max(32, len(plaintext.encode("utf-8"))),
                step=1,
            )
            if st.button("Generate Random Key"):
                st.session_state["xor_key"] = XORCipher.generate_key(int(stream_length))
            key = st.text_input("Keystream / Key (hex)", key="xor_key", placeholder="e.g. 001122aabbcc...")
            st.caption(
                f"UTF-8 input length: {len(plaintext.encode('utf-8'))} bytes. "
                "Supply at least one key byte per plaintext byte (key bytes are not cycled). "
                "Encryption outputs hex; decryption expects hex."
            )
            col1, col2 = st.columns(2)
            with col1:
                if st.button("Encrypt", use_container_width=True):
                    try:
                        crypto_action = "Encryption"
                        crypto_output = cipher.encrypt(plaintext, key)
                    except ValueError as exc:
                        crypto_error = f"Encryption failed: {exc}"
            with col2:
                if st.button("Decrypt", use_container_width=True):
                    try:
                        crypto_action = "Decryption"
                        crypto_output = cipher.decrypt(plaintext, key)
                    except ValueError as exc:
                        crypto_error = f"Decryption failed: {exc}"

        elif selected_algo == "7. 2DES":
            cipher = TwoDESCipher()
            two_des_key_bits = st.slider(
                "Demo Key Bits (per key)",
                min_value=4,
                max_value=16,
                value=two_des_key_bits,
                key="two_des_key_bits",
            )
            force_new = st.button("Generate New Keypair")
            _ensure_two_des_keys(cipher, two_des_key_bits, force=force_new)
            key1 = st.text_input("DES Key 1 (hex)", key="two_des_key1")
            key2 = st.text_input("DES Key 2 (hex)", key="two_des_key2")
            st.caption(
                f"DES keys are 64-bit hex values. Demo keys restrict each key to a {two_des_key_bits}-bit "
                "search space so the meet-in-the-middle attack remains tractable."
            )
            keys = (key1, key2)
            col1, col2 = st.columns(2)
            with col1:
                if st.button("Encrypt", use_container_width=True):
                    try:
                        crypto_action = "Encryption"
                        crypto_output = cipher.encrypt(plaintext, keys)
                    except ValueError as exc:
                        crypto_error = f"Encryption failed: {exc}"
            with col2:
                if st.button("Decrypt", use_container_width=True):
                    try:
                        crypto_action = "Decryption"
                        crypto_output = cipher.decrypt(plaintext, keys)
                    except ValueError as exc:
                        crypto_error = f"Decryption failed: {exc}"

        elif selected_algo == "8. AES (CBC)":
            aes_key_bits = st.selectbox("Key Size (bits)", [128, 192, 256], key="aes_key_bits")
            cipher = AESCipher()
            force_new = st.button("Generate Random Key")
            _ensure_aes_key(cipher, aes_key_bits, force=force_new)
            key = st.text_input("Key (hex)", key="aes_key")
            iv_input = st.text_input(
                "IV (hex, optional)",
                placeholder="Leave blank for random 16-byte IV, or enter 32 hex chars...",
            )
            st.caption(
                f"AES-{aes_key_bits}-CBC prepends the 16-byte IV to the ciphertext (IV || C) as hex. "
                "Supplying a fixed IV demonstrates IV reuse."
            )

            col1, col2 = st.columns(2)
            with col1:
                if st.button("Encrypt", use_container_width=True):
                    try:
                        crypto_action = "Encryption"
                        iv_arg = iv_input.strip() if iv_input.strip() else None
                        crypto_output = cipher.encrypt(plaintext, key, iv=iv_arg)
                    except ValueError as exc:
                        crypto_error = f"Encryption failed: {exc}"
            with col2:
                if st.button("Decrypt", use_container_width=True):
                    try:
                        crypto_action = "Decryption"
                        crypto_output = cipher.decrypt(plaintext, key)
                    except ValueError as exc:
                        crypto_error = f"Decryption failed: {exc}"

        elif selected_algo == "9. RSA":
            cipher = RSACipher()
            bits = st.slider("Modulus Bit Size", 16, 256, 36, step=2)
            close_primes = st.checkbox("Generate close primes (p ≈ q)")
            force_new = st.button("Generate New Keypair")
            _ensure_rsa_keys(cipher, bits, close_primes, force=force_new)

            pub = st.session_state["rsa_pub"]
            priv = st.session_state["rsa_priv"]
            st.caption(f"Public Key: e={pub['e']}, n={pub['n']} ({pub['n'].bit_length()}-bit)")
            st.caption(f"Private Key: d={priv['d']} (p={priv['p']}, q={priv['q']})")

            col1, col2 = st.columns(2)
            with col1:
                if st.button("Encrypt", use_container_width=True):
                    try:
                        crypto_action = "Encryption"
                        crypto_output = cipher.encrypt(plaintext, pub)
                        output_code_lang = "json"
                    except Exception as exc:
                        crypto_error = f"Encryption failed: {exc}"
            with col2:
                if st.button("Decrypt", use_container_width=True):
                    try:
                        crypto_action = "Decryption"
                        crypto_output = cipher.decrypt(plaintext, priv)
                    except Exception as exc:
                        crypto_error = f"Decryption failed: {exc}"

        elif selected_algo == "10. ElGamal":
            cipher = ElGamalCipher()
            bits = st.slider("Prime Bit Size", 12, 64, 24)
            force_new = st.button("Generate New Keypair")
            _ensure_elgamal_keys(cipher, bits, force=force_new)

            pub = st.session_state["elgamal_pub"]
            priv = st.session_state["elgamal_priv"]
            st.caption(f"Public Key: p={pub['p']}, g={pub['g']}, h={pub['h']} | Private Key: x={priv['x']}")
            nonce_input = st.text_input(
                "Nonce k (optional)",
                placeholder="Leave blank for random nonce, or enter an integer (e.g., 12345)...",
            )

            col1, col2 = st.columns(2)
            with col1:
                if st.button("Encrypt", use_container_width=True):
                    fixed_k = None
                    if nonce_input.strip():
                        try:
                            fixed_k = int(nonce_input.strip())
                            if not (2 <= fixed_k <= pub["p"] - 2):
                                crypto_error = f"Nonce k must be between 2 and p - 2 ({pub['p'] - 2})."
                        except ValueError:
                            crypto_error = "Nonce k must be an integer (or leave blank for a random nonce)."

                    if crypto_error is None:
                        try:
                            crypto_action = "Encryption"
                            crypto_output = cipher.encrypt(plaintext, pub, fixed_nonce=fixed_k)
                            st.session_state["elgamal_last_ct"] = crypto_output
                            output_code_lang = "json"
                        except Exception as exc:
                            crypto_error = f"Encryption failed: {exc}"
            with col2:
                if st.button("Decrypt", use_container_width=True):
                    try:
                        crypto_action = "Decryption"
                        crypto_output = cipher.decrypt(plaintext, priv)
                    except Exception as exc:
                        crypto_error = f"Decryption failed: {exc}"

        _render_crypto_result(
            action=crypto_action,
            output=crypto_output if crypto_error is None else None,
            error=crypto_error,
            code_language=output_code_lang,
        )

# ---------------------------------------------------------------------------
# Tab 2: Cryptanalysis (Crack)
# ---------------------------------------------------------------------------
with tab_attack:
    st.subheader(f"{selected_algo} — Cryptanalysis")

    if selected_algo in UNIMPLEMENTED_ALGORITHMS:
        st.info(f"{selected_algo} is not implemented yet. Select another algorithm in the sidebar to continue.")
    else:
        target_ciphertext = st.text_area("Ciphertext to Crack", placeholder="Paste ciphertext here...")

        if selected_algo == "1. Caesar":
            st.info(
                "Tests every modular shift and ranks candidates using the selected language's "
                "letter log-likelihood. Encryption-tab keys are not used."
            )
            if st.button("Start Attack", type="primary"):
                with st.spinner("Running Caesar cryptanalysis..."):
                    result = CaesarAttacker(language=lang_code).crack(target_ciphertext)

                if not _render_attack_error(result):
                    c1, c2, c3 = st.columns(3)
                    c1.metric("Recovered Key", result.recovered_key)
                    c2.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
                    c3.metric("Log-Likelihood", result.metadata["log_likelihood"])
                    _render_attack_advisories(result)
                    _render_recovered_plaintext(result.recovered_plaintext)
                    st.write("Top 5 Candidates:")
                    st.dataframe(result.metadata["top_candidates"], use_container_width=True)

        elif selected_algo == "2. Vigenère":
            st.info(
                "Estimates key length via Index of Coincidence and Kasiski examination, then solves "
                "each column using log-likelihood and BIC ranking. Encryption-tab keys are not used."
            )
            max_k = st.slider("Max Key Length to Search", min_value=2, max_value=25, value=16)
            if st.button("Start Attack", type="primary"):
                with st.spinner("Running Vigenère cryptanalysis..."):
                    result = VigenereAttacker(language=lang_code, max_key_length=max_k).crack(target_ciphertext)

                if not _render_attack_error(result):
                    c1, c2, c3 = st.columns(3)
                    c1.metric("Recovered Key", result.recovered_key)
                    c2.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
                    c3.metric("BIC Score", result.metadata["bic_score"])
                    _render_attack_advisories(result)
                    _render_recovered_plaintext(result.recovered_plaintext)
                    st.write(
                        f"Index of Coincidence by Key Length (Expected ≈ {result.metadata.get('expected_ioc')}):"
                    )
                    ioc_chart_data = {
                        row["key_length"]: row["avg_ioc"]
                        for row in result.metadata.get("ioc_table", [])
                    }
                    st.bar_chart(ioc_chart_data)
                    st.write("Top Candidate Keys:")
                    st.dataframe(result.metadata.get("top_candidates", []), use_container_width=True)

        elif selected_algo == "3. Monoalphabetic Substitution":
            attack_mode = st.radio("Attack Method", ["N-gram Search", "Frequency Analysis", "Known Plaintext"])
            mode = {
                "N-gram Search": "annealing",
                "Frequency Analysis": "frequency",
                "Known Plaintext": "known_plaintext",
            }[attack_mode]
            timeout_sec, restarts = 10, 12
            known_plaintext = ""

            if mode == "annealing":
                st.info(
                    "Refines a frequency-based starting key using offline 3/4-gram patterns and word "
                    "boundaries. Encryption-tab keys are not used."
                )
                timeout_sec = st.slider("Time Limit (seconds)", 1, 60, 10)
                restarts = st.slider("Search Restarts", 1, 50, 12)
                st.caption(
                    "Longer texts with preserved word boundaries improve recovery; "
                    "the search may finish early if it converges."
                )
            elif mode == "frequency":
                st.info(
                    "Maps letters directly by single-letter frequency. Encryption-tab keys are not used; "
                    "use N-gram Search for stronger recovery."
                )
            else:
                st.info(
                    "Derives letter mappings from a known plaintext aligned with the full ciphertext. "
                    "Letters absent from the known text remain ambiguous."
                )
                known_plaintext = st.text_area("Known Plaintext (aligned with entire ciphertext)")

            if st.button("Start Attack", type="primary"):
                try:
                    with st.spinner("Running substitution cryptanalysis..."):
                        result = SubstitutionAttacker(lang_code).crack(
                            target_ciphertext,
                            mode=mode,
                            known_plaintext=known_plaintext,
                            timeout_sec=timeout_sec,
                            restarts=restarts,
                        )
                except ValueError as exc:
                    st.error(str(exc))
                else:
                    if not _render_attack_error(result):
                        c1, c2, c3 = st.columns(3)
                        c1.metric("Confirmed Mappings", result.metadata["confirmed_mappings"])
                        c2.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
                        if mode == "annealing":
                            c3.metric("N-gram Score (higher is better)", result.metadata["score"])
                        else:
                            c3.metric("Method", attack_mode)

                        short_input = (
                            mode == "annealing"
                            and len(SubstitutionCipher(lang_code).lang.normalize_letters(target_ciphertext)) < 100
                        )
                        _render_attack_advisories(result, short_text=short_input)
                        _render_recovered_plaintext(result.recovered_plaintext)

                        st.write("Recovered Key:")
                        st.code(result.recovered_key, language="text")
                        st.caption(f"Plain alphabet: {SubstitutionCipher(lang_code).lang.upper}")
                        if mode == "annealing":
                            st.caption(
                                f"Completed restarts: {result.metadata['restarts_completed']} / "
                                f"{result.metadata['restarts_requested']}. "
                                "N-gram score is a relative language-model metric, not a confidence percentage."
                            )
                            st.write("Top Candidate Keys:")
                            st.dataframe(result.metadata["top_candidates"], use_container_width=True)
                        st.write("Letter Frequency Comparison:")
                        st.dataframe(result.metadata["frequency_table"], use_container_width=True)

        elif selected_algo == "4. Hill Cipher":
            attack_mode = st.radio("Attack Method", ["Known Plaintext", "Ciphertext Only"])
            attack_padding = st.checkbox(
                "Ciphertext uses reversible padding",
                value=True,
                key="hill_attack_padding",
            )
            st.caption(
                "Matrix size (2x2 or 3x3) is inferred automatically when compatible. "
                "Encryption-tab keys and matrix-size selections are not used."
            )
            options: dict = {"block_size": "auto", "padding": attack_padding}

            if attack_mode == "Known Plaintext":
                st.info(
                    "Recovers the matrix from linearly independent plaintext/ciphertext blocks starting at "
                    "the same block boundary (at least 4 letters for 2x2, 9 for 3x3)."
                )
                known_plaintext = st.text_area("Known Plaintext")
                known_ciphertext = st.text_area(
                    "Matching Known Ciphertext (optional)",
                    help="Leave blank if Known Plaintext is a prefix of Ciphertext to Crack. "
                         "Otherwise paste its matching ciphertext encrypted with the same key.",
                )
                st.caption(
                    "Only alphabet letters form blocks; spaces and punctuation are skipped, and any "
                    "incomplete trailing block is ignored."
                )
                options.update({
                    "mode": "known_plaintext",
                    "known_plaintext": known_plaintext,
                    "known_ciphertext": known_ciphertext if known_ciphertext.strip() else target_ciphertext,
                })
            else:
                st.info(
                    "Ranks candidate matrices using row shortlisting, 3x3 pair beam search, and offline "
                    "n-gram scoring. Encryption-tab keys are not used."
                )
                options.update({
                    "mode": "ciphertext_only",
                    "timeout_sec": st.slider("Time Limit (seconds)", 1, 60, 10),
                    "row_candidates": st.slider("Candidate Rows per Position", 16, 128, 64, step=16),
                })
                st.caption(
                    "A wider row shortlist evaluates more matrices and takes longer; longer natural text "
                    "improves statistical ranking."
                )

            if st.button("Start Attack", type="primary"):
                with st.spinner("Running Hill cryptanalysis..."):
                    result = HillAttacker(lang_code).crack(target_ciphertext, **options)

                if not _render_attack_error(result):
                    c1, c2, c3 = st.columns(3)
                    c1.metric(
                        "Estimated Matrix Size",
                        f"{result.metadata['estimated_block_size']}x{result.metadata['estimated_block_size']}",
                    )
                    c2.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
                    if attack_mode == "Known Plaintext":
                        c3.metric("Known Blocks Used", result.metadata["known_blocks_used"])
                    else:
                        c3.metric("N-gram Score (higher is better)", result.metadata["score"])

                    _render_attack_advisories(result)
                    _render_recovered_plaintext(result.recovered_plaintext)

                    st.write("Recovered Key Matrix:" if attack_mode == "Known Plaintext" else "Estimated Key Matrix:")
                    st.code(json.dumps(result.recovered_key), language="json")
                    if attack_mode == "Known Plaintext":
                        st.caption(
                            f"Modulus: {result.metadata['modulus']}. "
                            f"Unused partial-block letters: {result.metadata['unused_partial_letters']}."
                        )
                    else:
                        st.caption(
                            f"Evaluated matrices: {result.metadata['candidates_evaluated']}. "
                            "N-gram score is a relative language-model metric, not a confidence percentage."
                        )
                    st.write("Top Candidate Keys:")
                    st.dataframe(
                        [{**row, "key": json.dumps(row["key"])} for row in result.metadata["top_candidates"]],
                        use_container_width=True,
                    )
                    st.write("Matrix Size Attempts:")
                    st.dataframe(result.metadata["size_results"], use_container_width=True)

        elif selected_algo == "5. Columnar Transposition":
            st.info(
                "Tests candidate key widths and ranks column permutations using the offline n-gram model. "
                "Encryption-tab keys are not used."
            )
            max_key_length = st.slider("Max Key Length to Search", 2, 12, 8)
            timeout_sec = st.slider("Time Limit (seconds)", 1, 30, 5)
            if st.button("Start Attack", type="primary"):
                with st.spinner("Running columnar transposition cryptanalysis..."):
                    result = ColumnarTranspositionAttacker(lang_code).crack(
                        target_ciphertext,
                        max_key_length=max_key_length,
                        timeout_sec=timeout_sec,
                    )

                if not _render_attack_error(result):
                    c1, c2, c3 = st.columns(3)
                    c1.metric("Estimated Key", result.recovered_key)
                    c2.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
                    c3.metric("N-gram Score (higher is better)", result.metadata["score"])
                    _render_attack_advisories(result)
                    _render_recovered_plaintext(result.recovered_plaintext)
                    st.write("Top Candidate Keys:")
                    st.dataframe(result.metadata["top_candidates"], use_container_width=True)

        elif selected_algo == "6. XOR / Stream Cipher":
            attack_mode = st.radio(
                "Attack Method",
                ["Crib Dragging", "Known Plaintext", "Many-Time Pad (Space Voting)"],
            )
            st.info(
                "Exploits keystream reuse starting from byte 0 (C1 XOR C2 = P1 XOR P2). "
                "Encryption-tab keys are not used."
            )
            options = {}
            if attack_mode == "Many-Time Pad (Space Voting)":
                additional = st.text_area("Additional Ciphertexts (hex, one message per line)")
                st.caption(
                    "Provide at least two additional ciphertexts. Space voting is an ASCII heuristic and "
                    "may leave gaps or misclassify multi-byte UTF-8 characters."
                )
                options.update({
                    "mode": "many_time_pad",
                    "ciphertexts": [line.strip() for line in additional.splitlines() if line.strip()],
                })
            else:
                other = st.text_area("Other Ciphertext (hex)")
                options["other_ciphertext"] = other
                if attack_mode == "Known Plaintext":
                    options.update({
                        "mode": "known_plaintext",
                        "known_plaintext": st.text_area("Known Text from Other Message"),
                        "offset": int(st.number_input("Known Text Byte Offset", min_value=0, value=0, step=1)),
                    })
                    st.caption(
                        "Only keystream positions covered by the known text are recovered; "
                        "bytes beyond it remain unknown."
                    )
                else:
                    options["mode"] = "crib_dragging"
                    options["crib"] = st.text_input(
                        "Crib / Guessed Text (other message)",
                        placeholder="e.g. the meeting",
                    )
                    language = st.selectbox("Scoring Language", ["English", "Turkish"])
                    options["language"] = "en" if language == "English" else "tr"
                    scan = st.checkbox("Scan All Byte Positions", value=True)
                    offset = int(st.number_input("Crib Byte Offset", min_value=0, value=0, step=1, disabled=scan))
                    options["offset"] = None if scan else offset
                    options["timeout_sec"] = st.slider("Time Limit (seconds)", 1, 30, 5)
                    st.caption(
                        "Positions are byte offsets (not character indices; non-ASCII UTF-8 characters occupy "
                        "multiple bytes). Candidates are ranked with the offline n-gram models."
                    )

            if st.button("Start Attack", type="primary"):
                with st.spinner("Running XOR keystream-reuse analysis..."):
                    result = XORAttacker().crack(target_ciphertext, **options)

                if not _render_attack_error(result):
                    c1, c2, c3 = st.columns(3)
                    c1.metric(
                        "Recovered Bytes",
                        f"{result.metadata['recovered_byte_count']} / {result.metadata['target_byte_count']}",
                    )
                    c2.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
                    c3.metric("Byte Coverage (%)", result.metadata["coverage_percent"])

                    _render_attack_advisories(result)
                    if result.metadata["recovered_byte_count"] == 0:
                        if result.metadata.get("mode") == "many_time_pad":
                            st.info("No consistent space-voting evidence was found; no target bytes were inferred.")
                        else:
                            st.info("No target bytes were recovered.")

                    _render_recovered_plaintext(result.recovered_plaintext)
                    st.write("Partial Keystream (hex; ?? = unknown):")
                    st.code(result.recovered_key, language="text")
                    st.write("Recovered Target Bytes (hex; ?? = unknown):")
                    st.code(result.metadata["recovered_hex"], language="text")
                    if "pair_xor_hex" in result.metadata:
                        with st.expander("Ciphertext XOR (equals plaintext XOR under reuse)"):
                            st.code(result.metadata["pair_xor_hex"], language="text")
                    if "top_candidates" in result.metadata:
                        st.write("Crib Position Candidates (byte offsets):")
                        st.dataframe(result.metadata["top_candidates"], use_container_width=True)

        elif selected_algo == "7. 2DES":
            st.info(
                f"Runs a known-plaintext Meet-in-the-Middle attack over the {two_des_key_bits}-bit-per-key "
                "demo space (configured in Encrypt / Decrypt), then decrypts the target ciphertext."
            )
            known_plaintext = st.text_area("Known Plaintext")
            known_ciphertext = st.text_area("Matching Known Ciphertext (hex)")
            timeout_sec = st.slider("Time Limit (seconds)", 1, 60, 10)
            if st.button("Start Attack", type="primary"):
                with st.spinner("Running 2DES Meet-in-the-Middle attack..."):
                    result = TwoDESAttacker().crack(
                        target_ciphertext,
                        known_plaintext=known_plaintext,
                        known_ciphertext=known_ciphertext,
                        key_bits=two_des_key_bits,
                        timeout_sec=timeout_sec,
                    )

                if not _render_attack_error(result):
                    c1, c2, c3 = st.columns(3)
                    c1.metric("Key 1", result.recovered_key[0])
                    c2.metric("Key 2", result.recovered_key[1])
                    c3.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
                    st.caption(f"Search steps: {result.metadata['steps']:,}")
                    _render_attack_advisories(result)
                    _render_recovered_plaintext(result.recovered_plaintext)

        elif selected_algo == "8. AES (CBC)":
            attack_mode = st.radio(
                "Attack Method",
                ["CBC Padding Oracle", "CBC IV Reuse"],
            )
            attacker = AESAttacker()
            options: dict = {}

            if attack_mode == "CBC Padding Oracle":
                options["mode"] = "padding_oracle"
                active_key = st.session_state["aes_key"]
                st.info(
                    "Decrypts CBC ciphertext byte-by-byte using only a simulated server PKCS#7 padding "
                    "oracle backed by the active Encrypt / Decrypt key."
                )
                st.caption(
                    f"Simulated oracle uses the active {len(AESCipher.parse_key(active_key)) * 8}-bit key; "
                    "the attacker receives only valid/invalid padding booleans."
                )
                options["oracle"] = _make_aes_padding_oracle(active_key)
                options["timeout_sec"] = st.slider("Time Limit (seconds)", 1, 60, 10)
            else:
                options["mode"] = "iv_reuse"
                st.info(
                    "Compares two CBC ciphertexts to detect IV reuse and recover shared leading plaintext "
                    "blocks using known plaintext from the other message."
                )
                options["other_ciphertext"] = st.text_area("Other CBC Ciphertext (hex)")
                options["known_plaintext"] = st.text_area("Known Plaintext from Other Message (optional)")

            if st.button("Start Attack", type="primary"):
                with st.spinner("Running AES cryptanalysis..."):
                    result = attacker.crack(target_ciphertext, **options)

                if not _render_attack_error(result):
                    if result.metadata["mode"] == "padding_oracle":
                        c1, c2, c3 = st.columns(3)
                        c1.metric("Blocks Recovered", result.metadata["blocks_recovered"])
                        c2.metric("Oracle Queries", f"{result.metadata['oracle_queries']:,}")
                        c3.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
                        _render_attack_advisories(result)
                        if not result.metadata["padding_valid"]:
                            st.warning("Recovered bytes did not end in valid PKCS#7 padding; showing raw bytes.")
                        _render_recovered_plaintext(result.recovered_plaintext)
                        st.write("Recovered Plaintext (hex):")
                        st.code(result.metadata["recovered_hex"], language="text")
                    else:
                        c1, c2, c3 = st.columns(3)
                        c1.metric("IV Reused", "Yes" if result.metadata["iv_reused"] else "No")
                        c2.metric("Shared Prefix Blocks", result.metadata["shared_prefix_blocks"])
                        c3.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
                        st.caption(
                            f"Target IV: {result.metadata['iv1_hex']} | "
                            f"Other IV: {result.metadata['iv2_hex']}"
                        )
                        _render_attack_advisories(result)
                        if result.recovered_plaintext is not None:
                            _render_recovered_plaintext(result.recovered_plaintext)
                        else:
                            st.info(
                                "Provide matching known plaintext for the other message when shared prefix "
                                "blocks exist to display recovered prefix bytes."
                            )

        elif selected_algo == "9. RSA":
            attack_mode = st.radio(
                "Attack Method",
                ["Pollard's Rho (Small Modulus Factorization)", "Fermat's Factorization (Close Primes p ≈ q)"],
            )
            st.info(
                "Factors the public modulus n from the active Encrypt / Decrypt keypair to recover "
                "the private exponent d."
            )
            pub = st.session_state["rsa_pub"]
            st.caption(f"Target Public Key: e={pub['e']}, n={pub['n']} ({pub['n'].bit_length()}-bit)")
            timeout_sec = st.slider("Time Limit (seconds)", 1, 30, 5)
            mode_key = "pollard_rho" if attack_mode.startswith("Pollard") else "fermat"

            if st.button("Start Attack", type="primary"):
                with st.spinner("Running RSA factorization attack..."):
                    result = RSAAttacker().crack(
                        target_ciphertext,
                        mode=mode_key,
                        public_key=pub,
                        timeout_sec=timeout_sec,
                    )

                if not _render_attack_error(result):
                    c1, c2, c3 = st.columns(3)
                    c1.metric("Recovered d", str(result.recovered_key))
                    c2.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
                    c3.metric("Steps", f"{result.metadata.get('steps', 0):,}")
                    st.caption(f"Factored Primes: p = {result.metadata['p']}, q = {result.metadata['q']}")
                    _render_attack_advisories(result)
                    _render_recovered_plaintext(result.recovered_plaintext)

        elif selected_algo == "10. ElGamal":
            attack_mode = st.radio(
                "Attack Method",
                ["Baby-Step Giant-Step (Recover Private Key x)", "Nonce Reuse (Known Plaintext)"],
            )
            pub = st.session_state["elgamal_pub"]
            if attack_mode.startswith("Baby-Step"):
                st.info(
                    "Solves the discrete logarithm g^x ≡ h (mod p) for the active Encrypt / Decrypt "
                    "keypair using Baby-Step Giant-Step."
                )
            else:
                st.info(
                    "Recovers the target plaintext when both the known message and target ciphertext share "
                    "the same ephemeral nonce k (matching c1)."
                )
            st.caption(f"Target Public Key: p={pub['p']}, g={pub['g']}, h={pub['h']}")

            if attack_mode.startswith("Baby-Step"):
                timeout_sec = st.slider("Time Limit (seconds)", 1, 30, 5)
                if st.button("Start Attack", type="primary"):
                    with st.spinner("Running ElGamal BSGS attack..."):
                        result = ElGamalAttacker().crack(
                            target_ciphertext,
                            mode="bsgs",
                            public_key=pub,
                            timeout_sec=timeout_sec,
                        )

                    if not _render_attack_error(result):
                        c1, c2, c3 = st.columns(3)
                        c1.metric("Recovered Private Key (x)", str(result.recovered_key))
                        c2.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
                        c3.metric("Steps", f"{result.metadata.get('steps', 0):,}")
                        _render_attack_advisories(result)
                        _render_recovered_plaintext(result.recovered_plaintext)
            else:
                known_pt = st.text_area("Known Plaintext (encrypted with same nonce k)")
                known_ct = st.text_area("Matching Known Ciphertext (JSON pairs)")
                if st.button("Start Attack", type="primary"):
                    with st.spinner("Running ElGamal nonce-reuse attack..."):
                        result = ElGamalAttacker().crack(
                            target_ciphertext,
                            mode="nonce_reuse",
                            public_key=pub,
                            known_plaintext=known_pt,
                            known_ciphertext=known_ct,
                        )

                    if not _render_attack_error(result):
                        c1, c2 = st.columns(2)
                        c1.metric("Reused Nonce Matches", result.metadata.get("reused_c1_matches", 0))
                        c2.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
                        _render_attack_advisories(result)
                        _render_recovered_plaintext(result.recovered_plaintext)
