.PHONY: install_python install_rust uninstall

# Installs the `nonny` command (Python) with pipx; --force reinstalls over an existing install.
install_python:
	pipx install --force .

# Installs the `nonnyr` command (Rust) into ~/.cargo/bin.
install_rust:
	cargo install --locked --path rust --force

# Removes both commands; a command that is not installed is skipped.
uninstall:
	-pipx uninstall nonnymizer
	-cargo uninstall nonnymizer
