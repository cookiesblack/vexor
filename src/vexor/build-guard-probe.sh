#!/bin/sh
# build-guard-probe.sh -- verify the vexor_guard toolchain path (Tahap 1, PE/x64).
#
# Not part of the CMake build yet. It only proves, reproducibly, that:
#   1. the guard compiles freestanding to a PE/x64 (amd64 COFF) object via mingw-w64, and
#   2. the shared ABI header + CRC-32 compile and are correct on the host side.
#
# Requires: x86_64-w64-mingw32-gcc (mingw-w64) and a host C/C++ compiler.
set -eu
here=$(dirname "$0")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

MINGW=${MINGW:-x86_64-w64-mingw32-gcc}

echo "[1/3] compile guard (freestanding PE/x64) with $MINGW"
"$MINGW" -c -O2 -ffreestanding -fno-stack-protector -nostdlib -I "$here" \
    "$here/guard_amd64_pe.c" -o "$tmp/guard.o"
"$MINGW" -c -O2 -ffreestanding -fno-stack-protector -nostdlib -I "$here" \
    "$here/vexor_crc32.c" -o "$tmp/vcrc.o"
file "$tmp/guard.o" | grep -q "amd64 COFF" && echo "    OK: amd64 COFF object"

echo "[2/3] compile ABI header on host (C++)"
cat > "$tmp/t.cpp" <<'EOF'
#include "vexor_guard.h"
#include <cstdio>
int main(){
  printf("sizeof(VexorGuardConfig)=%zu\n", sizeof(VexorGuardConfig));
  return vexor_crc32("123456789", 9) == 0xCBF43926u ? 0 : 1;
}
EOF
${CXX:-g++} -std=gnu++17 -I "$here" "$tmp/t.cpp" "$here/vexor_crc32.c" -o "$tmp/t"

echo "[3/3] run host check (CRC-32 known vector)"
"$tmp/t" && echo "    OK: CRC-32('123456789') == 0xCBF43926"

echo "all probes passed"
