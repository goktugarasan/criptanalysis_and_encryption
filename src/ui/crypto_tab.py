"""Encrypt / Decrypt tab rendering for all 10 supported ciphers."""
from __future__ import annotations

import json

import streamlit as st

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
from ui.components import (
    UNIMPLEMENTED_ALGORITHMS,
    ensure_aes_key,
    ensure_elgamal_keys,
    ensure_rsa_keys,
    ensure_two_des_keys,
    render_crypto_result,
)


def render_crypto_tab(selected_algo: str, lang_code: str, two_des_key_bits: int) -> int:
    """Render Tab 1 (Encrypt / Decrypt) and return the active 2DES key bits."""
    st.subheader(f"{selected_algo} — Encrypt / Decrypt")

    if selected_algo in UNIMPLEMENTED_ALGORITHMS:
        st.info(f"{selected_algo} is not implemented yet. Select another algorithm in the sidebar to continue.")
        return two_des_key_bits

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
        ensure_two_des_keys(cipher, two_des_key_bits, force=force_new)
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
        ensure_aes_key(cipher, aes_key_bits, force=force_new)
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
        ensure_rsa_keys(cipher, bits, close_primes, force=force_new)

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
        ensure_elgamal_keys(cipher, bits, force=force_new)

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

    render_crypto_result(
        action=crypto_action,
        output=crypto_output if crypto_error is None else None,
        error=crypto_error,
        code_language=output_code_lang,
    )
    return two_des_key_bits
