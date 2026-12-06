"""Shared UI constants, rendering helpers, and session-state key managers."""
from __future__ import annotations

from typing import Callable

import streamlit as st

from ciphers.aes import AESCipher
from ciphers.elgamal import ElGamalCipher
from ciphers.rsa import RSACipher
from ciphers.two_des import TwoDESCipher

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
LANGUAGE_ALGORITHMS = set(ALGORITHMS[:6])

LANGUAGE_OPTIONS = {
    "English (26 letters)": "en",
    "Turkish (29 letters)": "tr",
}


def render_crypto_result(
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


def render_attack_error(result) -> bool:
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


def render_attack_advisories(result, *, short_text: bool = False) -> None:
    """Render standardized warning and timeout advisories for completed attacks."""
    warning_msg = result.metadata.get("warning")
    if warning_msg:
        st.warning(warning_msg)
    if result.metadata.get("timed_out"):
        st.warning("Time limit reached before exhaustive completion; showing the best candidate found so far.")
    if short_text:
        st.warning("Short input (< 100 letters): multiple keys may produce plausible text.")


def render_recovered_plaintext(text: str | bytes | None) -> None:
    """Render recovered plaintext consistently across all cryptanalysis tabs."""
    if text is None:
        return
    display_text = text.decode("utf-8", errors="replace") if isinstance(text, bytes) else text
    st.text_area("Recovered Plaintext", display_text, height=140)


def ensure_two_des_keys(cipher: TwoDESCipher, key_bits: int, *, force: bool = False) -> None:
    if (
        force
        or "two_des_key1" not in st.session_state
        or st.session_state.get("two_des_key_bits_used") != key_bits
    ):
        st.session_state["two_des_key1"], st.session_state["two_des_key2"] = (
            cipher.generate_keypair(key_bits)
        )
        st.session_state["two_des_key_bits_used"] = key_bits


def ensure_aes_key(cipher: AESCipher, key_bits: int, *, force: bool = False) -> None:
    if (
        force
        or "aes_key" not in st.session_state
        or st.session_state.get("aes_key_bits_used") != key_bits
    ):
        st.session_state["aes_key"] = cipher.generate_key(key_bits)
        st.session_state["aes_key_bits_used"] = key_bits


def make_aes_padding_oracle(key: str) -> Callable[[bytes], bool]:
    oracle_cipher = AESCipher()

    def oracle(candidate: bytes) -> bool:
        try:
            oracle_cipher.decrypt_bytes(candidate, key)
            return True
        except ValueError:
            return False

    return oracle


def ensure_rsa_keys(cipher: RSACipher, bits: int, close_primes: bool, *, force: bool = False) -> None:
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


def ensure_elgamal_keys(cipher: ElGamalCipher, bits: int, *, force: bool = False) -> None:
    if (
        force
        or "elgamal_pub" not in st.session_state
        or st.session_state.get("elgamal_bits_used") != bits
    ):
        pub, priv = cipher.generate_keypair(bits=bits)
        st.session_state["elgamal_pub"] = pub
        st.session_state["elgamal_priv"] = priv
        st.session_state["elgamal_bits_used"] = bits
