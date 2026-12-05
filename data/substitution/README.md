# Offline language models for Monoalphabetic Substitution

`en.json` and `tr.json` contain counts of character trigrams and quadgrams,
including word boundaries. They contain no plaintext test fixtures. They are
derived only from the **training** splits of Universal Dependencies release 2.15:

* English: [UD English EWT](https://github.com/UniversalDependencies/UD_English-EWT/tree/r2.15),
  Universal Dependencies contributors / Stanford University and original text authors.
  Model licensed **CC BY-SA 4.0**; see `LICENSE-en.txt` and upstream README for attribution.
* Turkish: [UD Turkish IMST](https://github.com/UniversalDependencies/UD_Turkish-IMST/tree/r2.15),
  Umut Sulubacak, Gülşen Eryiğit and the IMST/UD Turkish contributors.
  Model licensed **CC BY-NC-SA 4.0**; see `LICENSE-tr.txt` and upstream README for
  full contributors and citation details (Sulubacak & Eryiğit, 2018;
  Sulubacak et al., 2016, *Universal Dependencies for Turkish*, COLING).

These licenses apply to the respective derived model data. Changes from the source:
discarded linguistic annotations; language-aware case normalization; non-alphabet
characters collapsed to word boundaries; aggregated 3/4-gram counts. JSON metadata
records the exact source URL, input SHA-256 and sentence count.

Rebuild from the project root with `python data/substitution/build_models.py`
(network required only for rebuilding). Normal application use and tests need no
downloads or additional dependencies. Models are loaded relative to source files,
not the working directory. No user input is added to the models.
