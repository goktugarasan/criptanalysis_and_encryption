"""UI checks scoped to Monoalphabetic Substitution only."""
import pytest
from pathlib import Path
from streamlit.testing.v1 import AppTest

from ciphers.substitution import SubstitutionCipher


def open_substitution(language="en"):
    app = AppTest.from_file(Path(__file__).resolve().parents[1] / "app.py", default_timeout=20).run()
    app.sidebar.selectbox[0].select("3. Monoalphabetic Substitution").run()
    if language == "tr":
        app.sidebar.selectbox[1].select("Turkish (29 letters)").run()
    assert not app.exception
    return app


@pytest.mark.parametrize("language", ["en", "tr"])
def test_mono_ui_search_and_known_plaintext(language):
    app = open_substitution(language)
    cipher = SubstitutionCipher(language)
    plaintext = "Hello, World!" if language == "en" else "İyi günler, dünya!"
    ciphertext = cipher.encrypt(plaintext, cipher.lang.upper[::-1])
    next(t for t in app.text_area if t.label == "Ciphertext to Crack").set_value(ciphertext)
    next(s for s in app.slider if s.label == "Search Restarts").set_value(1)
    next(s for s in app.slider if s.label == "Search Time Limit (seconds)").set_value(1)
    next(b for b in app.button if b.label == "Start Attack").click().run()
    assert not app.exception
    assert any(m.label == "N-gram Score (higher is better)" for m in app.metric)
    assert any(t.label == "Recovered / Estimated Plaintext" for t in app.text_area)
    app.radio[0].set_value("Known Plaintext").run()
    next(t for t in app.text_area if t.label.startswith("Known Plaintext")).set_value(plaintext)
    next(b for b in app.button if b.label == "Start Attack").click().run()
    assert not app.exception
    assert next(t for t in app.text_area if t.label == "Recovered / Estimated Plaintext").value == plaintext
    app.radio[0].set_value("Frequency Analysis").run()
    next(b for b in app.button if b.label == "Start Attack").click().run()
    assert not app.exception
    assert any(t.label == "Recovered / Estimated Plaintext" for t in app.text_area)


def test_mono_ui_empty_and_invalid_inputs():
    app = open_substitution()
    next(b for b in app.button if b.label == "Start Attack").click().run()
    assert not app.exception
    assert "No valid alphabet letters" in app.error[0].value
    app.radio[0].set_value("Known Plaintext").run()
    next(t for t in app.text_area if t.label == "Ciphertext to Crack").set_value("ABCD")
    next(t for t in app.text_area if t.label.startswith("Known Plaintext")).set_value("A")
    next(b for b in app.button if b.label == "Start Attack").click().run()
    assert not app.exception
    assert "same length" in app.error[0].value
