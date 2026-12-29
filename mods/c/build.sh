#!/bin/sh
# Builds hello_c.wasm with clang and a WebAssembly linker (wasm-ld).
set -eu

dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)

# 1. wasm-ld on PATH, 2. a versioned wasm-ld-N, 3. the one shipped with Rust
find_linker()
{
    if command -v wasm-ld >/dev/null 2>&1; then
        command -v wasm-ld
        return 0
    fi
    for version in 22 21 20 19 18 17 16 15; do
        if command -v "wasm-ld-$version" >/dev/null 2>&1; then
            command -v "wasm-ld-$version"
            return 0
        fi
    done
    if command -v rustc >/dev/null 2>&1; then
        for candidate in "$(rustc --print sysroot)"/lib/rustlib/*/bin/gcc-ld/wasm-ld; do
            if [ -x "$candidate" ]; then
                printf '%s\n' "$candidate"
                return 0
            fi
        done
    fi
    return 1
}

if ! linker=$(find_linker); then
    echo "build.sh: no WebAssembly linker found." >&2
    echo "Looked for wasm-ld, wasm-ld-<version> and the linker of the Rust toolchain." >&2
    echo "Install LLVM's lld, or a Rust toolchain." >&2
    exit 1
fi

clang --target=wasm32 -std=c99 -ffreestanding -nostdlib -mbulk-memory -O2 -Wall -Wextra -Werror \
    -fuse-ld="$linker" \
    -Wl,--no-entry -Wl,--export-memory -Wl,-z,stack-size=65536 -Wl,--strip-all \
    -o "$dir/hello_c.wasm" "$dir/hello_c.c"

echo "built $dir/hello_c.wasm with $linker"
