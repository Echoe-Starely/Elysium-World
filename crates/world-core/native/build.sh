#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
out="$1"
export CGO_ENABLED=1 GOARCH=amd64 GOOS=linux GOWORK=off
"${GO:-go}" build -p "${NUM_JOBS:-4}" -tags netgo,osusergo,with_gvisor -mod=readonly \
  -trimpath -buildmode=c-archive -o "$out/libworldclients.a" .
if [[ "$2" == *musl ]]; then
    # musl invokes ELF init_array entries with no arguments. The Go 1.27
    # c-archive entry point expects argc and argv. Call it once from Rust
    # with a process-lifetime argv instead of reading undefined registers.
    cd "$out"
    ar p libworldclients.a go.o >original.o
    test "$(readelf -SW original.o | awk '$2 == ".init_array" {print $6}')" = 000008
    nm original.o | grep -E ' t _rt0_amd64_linux_lib$' >/dev/null
    objcopy --remove-section=.init_array --globalize-symbol=_rt0_amd64_linux_lib original.o go.o
    ar rcs libworldclients.a go.o
    rm -f original.o go.o
fi
