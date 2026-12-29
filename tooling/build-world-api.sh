#!/usr/bin/env bash
# Link the existing profile parser into the app worker without modifying the OS checkout.
set -euo pipefail
cd "$(dirname "$0")/.."
os="$(realpath "${1:-../Elysium-OS}")"
rev=6838c8afc2dc0889abc7466176d076b8a99c5ebd
export CARGO_TARGET_DIR="$(realpath -m "${CARGO_TARGET_DIR:-.tmp/world-api-target}")"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
sdk="$work/sdk"
mkdir "$sdk" "$work/elysium-world"
git -C "$os" archive "$rev" Cargo.toml crates vendor platform/openwrt/profiles \
    platform/openwrt/package/elysiumd/files packages/contracts | tar -xf - -C "$sdk"
cp -R crates/elysium-world/{Cargo.toml,src} "$work/elysium-world/"
cp api/*.rs "$sdk/crates/elysiumd/src/"
# Both crates must resolve the same libc. Only adjust the temporary r1294 manifest.
sed -i 's/^libc = "=0\.2\.189"$/libc = "=0.2.192"/' "$sdk/crates/elysiumd/Cargo.toml"
printf '\nelysium-world = { path = "../../../elysium-world" }\n' >> "$sdk/crates/elysiumd/Cargo.toml"
# The parser dependencies introduce another From impl. Disambiguate r1294's
# existing static error type in the scratch tree without changing backup logic.
sed -i "s/Ok(SourceAlias {/Ok::<_, \&'static str>(SourceAlias {/" "$sdk/crates/elysiumd/src/package_backup.rs"
cp tooling/world-api.Cargo.lock "$sdk/Cargo.lock"
cd "$sdk"
case "${2:-build}" in
    build) cargo build --locked --release --target x86_64-unknown-linux-musl -p elysiumd --bin world-api ;;
    test) cargo test --locked -p elysiumd --lib world ;;
    *) echo "Usage: bash tooling/build-world-api.sh [OS checkout] [build|test]" >&2; exit 2 ;;
esac
