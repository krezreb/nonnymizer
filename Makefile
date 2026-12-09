.PHONY: install_python install_python_ner install_rust uninstall web

# Installs the `nonny` command (Python) with pipx; --force reinstalls over an existing install.
install_python:
	pipx install --force .

# Installs `nonny` with spaCy and one NER model, for nonny mask --ner $(NER_MODEL). For en_core_web_trf, pass
# NER_TORCH=cpu to install the CPU build of torch first instead of the multi-GB CUDA one.
NER_MODEL ?= en_core_web_md
NER_MODEL_VERSION ?= 3.8.0
NER_TORCH ?=
install_python_ner:
	pipx install --force '.[ner]'
	$(if $(NER_TORCH),pipx runpip nonnymizer install torch --index-url https://download.pytorch.org/whl/$(NER_TORCH))
	pipx runpip nonnymizer install https://github.com/explosion/spacy-models/releases/download/$(NER_MODEL)-$(NER_MODEL_VERSION)/$(NER_MODEL)-$(NER_MODEL_VERSION)-py3-none-any.whl

# Installs the `nonnyr` command (Rust) into ~/.cargo/bin.
install_rust:
	cargo install --locked --path rust --force

# Removes both commands; a command that is not installed is skipped.
uninstall:
	-pipx uninstall nonnymizer
	-cargo uninstall nonnymizer

# Builds the exploratory web UI and serves it on http://127.0.0.1:8765. Needs Node.js, and a Python with the
# nonnymizer dependencies (the .venv from README's Testing section, or PYTHON=...).
PYTHON ?= .venv/bin/python
web:
	cd web && npm install && npm run build
	$(PYTHON) web/server.py
