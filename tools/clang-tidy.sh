#!/usr/bin/env bash
# Runs clang-tidy (checks in .clang-tidy) on PhylaxBox's own sources, using
# the compile commands of a configured build:
#
#   cmake --preset linux -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
#   tools/clang-tidy.sh build/linux [clang-tidy-15]
#
# Exits non-zero when there are findings.
set -euo pipefail
build="${1:?usage: tools/clang-tidy.sh <build dir> [clang-tidy binary]}"
tidy="${2:-clang-tidy}"
root="$(cd "$(dirname "$0")/.." && pwd)"
[ -f "$build/compile_commands.json" ] || { echo "no $build/compile_commands.json (configure with -DCMAKE_EXPORT_COMPILE_COMMANDS=ON)" >&2; exit 2; }

cd "$root"
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  mapfile -t files < <(git ls-files 'core/*.cpp' 'ipc/*.cpp' 'desktop/src/*.cpp' 'native-host/src/*.cpp')
else
  mapfile -t files < <(find core ipc desktop/src native-host/src -name '*.cpp' | sort)
fi
[ "${#files[@]}" -gt 0 ] || { echo "no sources found" >&2; exit 2; }
echo "clang-tidy: ${#files[@]} files"
printf '%s\0' "${files[@]}" |
  xargs -0 -P "$(nproc)" -n 2 "$tidy" -p "$build" --quiet --extra-arg=-Wno-unknown-warning-option 2>/dev/null
