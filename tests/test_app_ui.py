"""UI regression tests for Caesar, RSA, and ElGamal flows in app.py."""
from pathlib import Path
from streamlit.testing.v1 import AppTest

from ciphers.elgamal import ElGamalCipher

APP_PATH = Path(__file__).resolve().parents[1] / "app.py"


def test_caesar_ui_invalid_key_shows_error():
    app = AppTest.from_file(APP_PATH, default_timeout=20).run()
    app.sidebar.selectbox[0].select("1. Caesar").run()
    next(t for t in app.text_area if t.label == "Input Text").set_value("Hello")
    next(t for t in app.text_input if t.label == "Key").set_value("abc")
    next(b for b in app.button if b.label == "Encrypt").click().run()
    assert not app.exception
    assert "integer" in app.error[0].value.lower()


def test_rsa_ui_invalid_ciphertext_shows_error():
    app = AppTest.from_file(APP_PATH, default_timeout=20).run()
    app.sidebar.selectbox[0].select("9. RSA").run()
    next(t for t in app.text_area if t.label == "Ciphertext to Crack").set_value("not json")
    next(b for b in app.button if b.label == "Start RSA Attack").click().run()
    assert not app.exception
    assert "decryption failed" in app.error[0].value.lower()


def test_elgamal_ui_attack_mode_switching_and_nonce_reuse():
    app = AppTest.from_file(APP_PATH, default_timeout=20).run()
    app.sidebar.selectbox[0].select("10. ElGamal").run()
    assert not app.exception

    # Baby-Step Giant-Step should not display Nonce Reuse inputs.
    assert any(b.label == "Start BSGS Attack" for b in app.button)
    assert not any(b.label == "Start Nonce Reuse Attack" for b in app.button)

    # Switching to Nonce Reuse should display its inputs and perform recovery.
    app.radio[0].set_value("Nonce Reuse (Known Plaintext)").run()
    assert not app.exception
    assert any(b.label == "Start Nonce Reuse Attack" for b in app.button)
    assert not any(b.label == "Start BSGS Attack" for b in app.button)

    pub = app.session_state["elgamal_pub"]
    cipher = ElGamalCipher()
    reused_k = 123 if 2 <= 123 <= pub["p"] - 2 else 2
    known_msg = "Header"
    secret_msg = "Secret!"
    known_ct = cipher.encrypt(known_msg, pub, fixed_nonce=reused_k)
    target_ct = cipher.encrypt(secret_msg, pub, fixed_nonce=reused_k)

    next(t for t in app.text_area if t.label == "Ciphertext to Crack").set_value(target_ct)
    next(t for t in app.text_input if t.label.startswith("Known Plaintext")).set_value(known_msg)
    next(t for t in app.text_area if t.label.startswith("Known Ciphertext")).set_value(known_ct)
    next(b for b in app.button if b.label == "Start Nonce Reuse Attack").click().run()

    assert not app.exception
    assert next(t for t in app.text_area if t.label == "Recovered Plaintext").value == secret_msg
