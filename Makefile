# Shortcuts for cargo. The server is the crate in kernel/; the mods are a
# workspace of their own in mods/.

.PHONY: all build release debug mods fmt lint test stress clean

all: build mods

build release:
	cargo build --release -p carbon

debug:
	cargo build -p carbon

mods:
	cd mods && cargo build --release

fmt:
	cargo fmt --all
	cd mods && cargo fmt

lint:
	cargo clippy -p carbon --all-targets -- -D warnings
	cd mods && cargo clippy --release -- -D warnings

# Unit tests, then the black-box suites against the release build
test:
	cargo test -p carbon
	tests/rust_tests.sh

stress:
	tests/rust_tests.sh stress

clean:
	cargo clean
	cd mods && cargo clean
