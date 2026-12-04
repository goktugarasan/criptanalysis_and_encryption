import streamlit as st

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

st.title("🔐 Cryptanalysis & Encryption Lab")
st.sidebar.header("Algorithm Selection")
selected_algo = st.sidebar.selectbox("Choose an algorithm:", ALGORITHMS)

tab_crypto, tab_attack = st.tabs(["Encrypt / Decrypt", "Cryptanalysis (Crack)"])

with tab_crypto:
    st.subheader(f"{selected_algo} — Encrypt / Decrypt")
    plaintext = st.text_area("Input Text", placeholder="Enter plaintext or ciphertext...")
    key = st.text_input("Key", placeholder="Enter key...")

    col1, col2 = st.columns(2)
    with col1:
        if st.button("Encrypt", use_container_width=True):
            st.info(f"Encryption module for {selected_algo} is not connected yet.")
    with col2:
        if st.button("Decrypt", use_container_width=True):
            st.info(f"Decryption module for {selected_algo} is not connected yet.")

with tab_attack:
    st.subheader(f"{selected_algo} — Cryptanalysis")
    target_ciphertext = st.text_area("Ciphertext to Crack", placeholder="Paste ciphertext here...")

    if st.button("Start Attack", type="primary"):
        st.info(f"Cryptanalysis module for {selected_algo} is not connected yet.")
