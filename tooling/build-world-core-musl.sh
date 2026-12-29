#!/usr/bin/env bash
# Build the native x86_64 musl core with Zig 0.14.1 from its Linux archive.
# Host tools: Rust with the musl target, cc, CMake, Make, Perl, libclang,
# Go 1.27.5 and GNU binutils for the static client archive.
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_TARGET_DIR="$(realpath -m "${CARGO_TARGET_DIR:-crates/world-core/target}")"
zig="$(realpath "$(command -v "${ZIG:-zig}")")"
if [[ "$("$zig" version)" != 0.14.1 ]]; then
    echo "This helper targets Zig 0.14.1. Set ZIG to that binary." >&2
    exit 1
fi
work="$CARGO_TARGET_DIR/zig-musl"
mkdir -p "$work/lib"
export ZIG_GLOBAL_CACHE_DIR="$work/global" ZIG_LOCAL_CACHE_DIR="$work/local"
export WORLD_ZIG="$zig"
for tool in cc cxx; do
    cat > "$work/$tool" <<'WRAPPER'
#!/usr/bin/env bash
args=()
for x in "$@"; do
    case "$x" in
        x86_64-unknown-linux-musl) x=x86_64-linux-musl ;;
        --target=x86_64-unknown-linux-musl) continue ;;
    esac
    args+=("$x")
done
lang=cc
if [[ "${0##*/}" == cxx ]]; then lang=c++; fi
exec "$WORLD_ZIG" "$lang" -target x86_64-linux-musl "${args[@]}"
WRAPPER
    chmod 755 "$work/$tool"
done
export CC_x86_64_unknown_linux_musl="$work/cc"
export CXX_x86_64_unknown_linux_musl="$work/cxx"
headers="${zig%/*}/lib/libc/include"
test -d "$headers/generic-musl"
export BINDGEN_EXTRA_CLANG_ARGS_x86_64_unknown_linux_musl="${BINDGEN_EXTRA_CLANG_ARGS:-} -isystem $headers/x86_64-linux-musl -isystem $headers/generic-musl -isystem $headers/any-linux-any"

# boring-sys requests -lstdc++ on Linux. Use the target's matching static
# libc++ pair, preserving member order and keeping it out of host build tools.
printf 'int main() { return 0; }\n' > "$work/check.cc"
"$work/cxx" -static "$work/check.cc" -o "$work/check"
{
    printf 'GROUP ( '
    for lib in libc++.a libc++abi.a; do
        archive="$(find "$ZIG_GLOBAL_CACHE_DIR" -name "$lib" -print -quit)"
        test -s "$archive"
        printf '"%s" ' "$archive"
    done
    printf ')\n'
} > "$work/lib/libstdc++.a"
cat > "$work/musl-gcc" <<'LINK'
#!/usr/bin/env bash
exec cc -L"${0%/*}/lib" "$@"
LINK
chmod 755 "$work/musl-gcc"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="$work/musl-gcc"
cargo build --locked --release --target x86_64-unknown-linux-musl \
    --manifest-path crates/world-core/Cargo.toml --features native-clients --bin world-core "$@"
