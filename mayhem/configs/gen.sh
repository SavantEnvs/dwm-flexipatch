#!/usr/bin/env bash
# Generate patches.h + config.h for one build from upstream's *.def.h, the way upstream's Makefile
# does (cp config.def.h config.h), plus the patch toggles listed in configs/<name>/patches.on.
set -euo pipefail
src=$1 name=$2 out=$3
mkdir -p "$out"
cp "$src/config.def.h" "$out/config.h"
cp "$src/patches.def.h" "$out/patches.h"
while read -r p; do
  [ -n "$p" ] || continue
  case "$p" in \#*) continue;; esac
  set -- $p
  sed -i "s/^#define $1 [01]\$/#define $1 $2/" "$out/patches.h"
  grep -q "^#define $1 $2\$" "$out/patches.h" || { echo "gen.sh: no toggle $1 in patches.def.h" >&2; exit 1; }
done < "$src/mayhem/configs/$name/patches.on"
