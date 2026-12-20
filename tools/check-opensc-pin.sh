#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -euo pipefail
# Guard the OpenSC tree this project is bound to. The OpenSC card plugin reads
# eID cards of the second applet suite through the srbeid2 driver, which upstream
# OpenSC does not carry: the bound tree is an upstream commit with that driver
# and its helpers on top. Three properties of it are judged:
#
#   (a) the driver is in the bound commit -- without it everything still builds
#       and the plugin never claims those cards;
#   (b) UPSTREAM_BASE is an ancestor of the bound commit and the files that
#       differ from it are exactly EXPECTED_DELTA -- the driver and its helpers,
#       and nothing else, may tell the tree apart from upstream;
#   (c) no source file in the working tree is modified or untracked -- what is
#       compiled is what is bound.
#
# The base and the file set are stated here and nowhere else. Moving to a newer
# upstream commit changes UPSTREAM_BASE; a layer that touches another file
# changes EXPECTED_DELTA. Other tools read the base with --print-upstream-base.
#
# Exit codes: 0 the tree is as stated (or there is no checkout to judge),
# 1 a property does not hold, 2 bad usage.
UPSTREAM_BASE=d83210f70b40d6fb6eade261d2807c2a5d0da901
EXPECTED_DELTA='.gitignore
src/libopensc/Makefile.am
src/libopensc/Makefile.mak
src/libopensc/card-srbeid2.c
src/libopensc/card-srbeid2.h
src/libopensc/cardctl.h
src/libopensc/cards.h
src/libopensc/ctx.c
src/libopensc/pkcs15-srbeid2.c
src/libopensc/pkcs15-syn.c
src/libopensc/pkcs15-syn.h
src/libopensc/srbeid2-iface.c
src/libopensc/srbeid2-pin.c
src/libopensc/srbeid2-sdo.c
src/sm/sm-eac.c
src/sm/sm-eac.h
src/tests/unittests/Makefile.am
src/tests/unittests/Makefile.mak
src/tests/unittests/srbeid2-driver.c
src/tests/unittests/srbeid2-iface.c
src/tests/unittests/srbeid2-pin.c
src/tests/unittests/srbeid2-sdo.c'
DRIVER_FILES=(src/libopensc/card-srbeid2.c src/libopensc/pkcs15-srbeid2.c src/libopensc/srbeid2-iface.c
    src/libopensc/srbeid2-pin.c src/libopensc/srbeid2-sdo.c)

# The base is answered before anything looks at the tree: it must come out
# the same from a release tarball, where there is no checkout and the gate
# below is skipped.
case "${1:-}" in
    --print-upstream-base)
        printf '%s\n' "$UPSTREAM_BASE"
        exit 0
        ;;
    '') ;;
    *)
        echo "usage: $(basename "$0") [--print-upstream-base]" >&2
        exit 2
        ;;
esac

# For the self-test only, which judges fixture trees: another tree, and the
# base and file set that fixture has. Read only when set, and only by the
# gate: the option above always prints what is stated in this file.
UPSTREAM_BASE="${OPENSC_PIN_UPSTREAM_BASE:-$UPSTREAM_BASE}"
EXPECTED_DELTA="${OPENSC_PIN_EXPECTED_DELTA:-$EXPECTED_DELTA}"

cd "${OPENSC_PIN_TREE:-$(dirname "$0")/../thirdparty/opensc-source}"
# This is a developer-time drift guard. In a release-tarball / makepkg build the
# submodule source is unpacked WITHOUT a .git tree (and is already pinned by the
# source tarball's commit URL), so `git merge-base` cannot run — skip cleanly
# rather than hard-failing the cmake configure. The unpacked tree must be a
# checkout of its own: makepkg lays it inside the project's git clone, where a
# bare `git rev-parse` finds the PROJECT's repository and the ancestry check
# then asks it for OpenSC commits it can never have.
top="$(git rev-parse --show-toplevel 2>/dev/null || true)"
if [ -z "$top" ] || [ "$(cd "$top" && pwd -P)" != "$(pwd -P)" ]; then
    echo "opensc-pin: skipped (no git checkout — release-tarball/makepkg build; pin fixed by the source archive)"
    exit 0
fi

bad=0
fail() {
    echo "ERROR: opensc-pin: $*"
    bad=1
}

# (a) the driver is in the bound commit.
for path in "${DRIVER_FILES[@]}"; do
    git cat-file -e "HEAD:$path" 2>/dev/null \
        || fail "(a) $path is not in the bound commit -- the srbeid2 driver is missing from the tree"
done

# (b) the tree is the upstream base plus exactly the expected files.
if git merge-base --is-ancestor "$UPSTREAM_BASE" HEAD 2>/dev/null; then
    want="$(printf '%s\n' "$EXPECTED_DELTA" | LC_ALL=C sort -u)"
    got="$(git diff --name-only --no-renames "$UPSTREAM_BASE" HEAD | LC_ALL=C sort -u)"
    while IFS= read -r path; do
        [ -n "$path" ] && fail "(b) $path differs from the upstream base and is not an expected file"
    done < <(LC_ALL=C comm -13 <(printf '%s\n' "$want") <(printf '%s\n' "$got"))
    while IFS= read -r path; do
        [ -n "$path" ] && fail "(b) $path is an expected file and does not differ from the upstream base"
    done < <(LC_ALL=C comm -23 <(printf '%s\n' "$want") <(printf '%s\n' "$got"))
else
    fail "(b) $UPSTREAM_BASE, the upstream base, is not an ancestor of the bound commit"
fi

# (c) the sources in the working tree are the bound ones. Build artefacts are
# not sources and are not looked at.
while IFS= read -r line; do
    [ -n "$line" ] && fail "(c) ${line:3} is modified or untracked in the working tree (status '${line:0:2}')"
done < <(git status --porcelain --untracked-files=all -- ':(glob)**/*.c' ':(glob)**/*.h' \
    ':(glob)**/Makefile.am' ':(glob)**/Makefile.mak' 'configure.ac' ':(glob)**/*.exports' ':(glob)**/*.xml.in')

if [ "$bad" -ne 0 ]; then
    echo "       Bound commit: $(git rev-parse HEAD). Rebind thirdparty/opensc-source to a commit"
    echo "       that is the upstream base plus the driver, or restore its working tree."
    exit 1
fi
echo "opensc-pin: driver present, differs from upstream $(git rev-parse --short "$UPSTREAM_BASE") by the expected files only, sources unmodified (HEAD=$(git rev-parse --short HEAD))"
