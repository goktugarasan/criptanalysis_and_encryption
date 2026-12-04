import streamlit as st

from attacks.caesar_attack import CaesarAttacker
from ciphers.caesar import CaesarCipher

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
    "8. AES (ECB & CBC)",
    "9. RSA",
    "10. DSA",
]

LANGUAGE_OPTIONS = {
    "English (26 letters)": "en",
    "Turkish (29 letters)": "tr",
}

st.title("🔐 Cryptanalysis & Encryption Lab")
st.sidebar.header("Settings")
selected_algo = st.sidebar.selectbox("Algorithm:", ALGORITHMS)
selected_lang_label = st.sidebar.selectbox("Language (Classical Ciphers):", list(LANGUAGE_OPTIONS.keys()))
lang_code = LANGUAGE_OPTIONS[selected_lang_label]

tab_crypto, tab_attack = st.tabs(["Encrypt / Decrypt", "Cryptanalysis (Crack)"])

with tab_crypto:
    st.subheader(f"{selected_algo} — Encrypt / Decrypt")
    plaintext = st.text_area("Input Text", placeholder="Enter plaintext or ciphertext...")
    key = st.text_input("Key", placeholder="Enter integer shift (e.g., 3)...")

    col1, col2 = st.columns(2)
    if selected_algo == "1. Caesar":
        cipher = CaesarCipher(language=lang_code)
        with col1:
            if st.button("Encrypt", use_container_width=True):
                st.success(cipher.encrypt(plaintext, int(key or 0)))
        with col2:
            if st.button("Decrypt", use_container_width=True):
                st.success(cipher.decrypt(plaintext, int(key or 0)))
    else:
        with col1:
            if st.button("Encrypt", use_container_width=True):
                st.info(f"Encryption module for {selected_algo} is not connected yet.")
        with col2:
            if st.button("Decrypt", use_container_width=True):
                st.info(f"Decryption module for {selected_algo} is not connected yet.")

with tab_attack:
    st.subheader(f"{selected_algo} — Cryptanalysis")
    target_ciphertext = st.text_area("Ciphertext to Crack", placeholder="Paste ciphertext here...")

    if selected_algo == "1. Caesar":
        if st.button("Start Attack", type="primary"):
            attacker = CaesarAttacker(language=lang_code)
            result = attacker.crack(target_ciphertext)

            c1, c2, c3 = st.columns(3)
            c1.metric("Recovered Key", result.recovered_key)
            c2.metric("Time (ms)", f"{result.elapsed_ms:.2f}")
            c3.metric("Chi-Squared Score", result.metadata["chi_squared"])

            st.text_area("Recovered Plaintext", result.recovered_plaintext, height=120)
            st.write("Top 5 Candidates:")
            st.dataframe(result.metadata["top_candidates"], use_container_width=True)
    else:
        if st.button("Start Attack", type="primary"):
            st.info(f"Cryptanalysis module for {selected_algo} is not connected yet.")
