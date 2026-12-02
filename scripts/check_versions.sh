#!/usr/bin/env bash
#
# Copyright 2026 Hewlett Packard Enterprise Development LP.
# SPDX-License-Identifier: MIT
#
# Checks that every place this package states its version agrees: setup.py,
# sev_pytools/__init__.py and the newest CHANGELOG.md entry. On a tag build (or
# with a tag argument) the tag must match as well. Run it before opening a
# release PR; CI runs it on every push.
#
# Usage: scripts/check_versions.sh [vX.Y.Z]
set -euo pipefail
cd "$(dirname "$0")/.."

PKG=sev_pytools
status=0
fail() { echo "error: $*" >&2; status=1; }

where=()
value=()
add() { where+=("$1"); value+=("${2:-<missing>}"); }

add "setup.py"                    "$(sed -n 's/^[[:space:]]*version="\([^"]*\)".*/\1/p' setup.py | head -1)"
add "${PKG}/__init__.py"          "$(sed -n 's/^__version__ = "\([^"]*\)".*/\1/p' "${PKG}/__init__.py")"
add "CHANGELOG.md (newest entry)" "$(sed -n 's/^## \[\([0-9][^]]*\)\].*/\1/p' CHANGELOG.md | head -1)"

tag=${1:-}
if [[ -z "$tag" && "${GITHUB_REF_TYPE:-}" == "tag" ]]; then
    tag=$GITHUB_REF_NAME
fi
if [[ -n "$tag" ]]; then
    add "tag ${tag}" "${tag#v}"
fi

version=${value[0]}
echo "${PKG} version:"
for i in "${!where[@]}"; do
    printf '  %-30s %s\n' "${where[$i]}" "${value[$i]}"
    [[ "${value[$i]}" == "$version" ]] || fail "${where[$i]} has '${value[$i]}', expected '${version}'"
done
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-.+][0-9A-Za-z.+-]*)?$ ]]; then
    fail "setup.py version '${version}' is not X.Y.Z"
fi

if [[ $status -eq 0 ]]; then
    echo "ok: ${PKG} ${version}"
fi
exit $status
