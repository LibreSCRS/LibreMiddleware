#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# SPDX-FileCopyrightText: 2026 hirashix0
#
# Selftest for tools/check-opensc-pin.sh.
#
# Each case is a fixture OpenSC tree: a small git repository with one
# "upstream" commit and one layer commit on top of it, handed to the gate
# through OPENSC_PIN_TREE together with the base and the file set that fixture
# should differ by. The green case and the cases one file short of it are
# judged by the file set the gate ships with instead, so the fixture there
# carries exactly the files the bound branch differs by. A tree without the
# driver, a layer that touches one file too many or one too few, a source file
# edited or added in the working tree and a base that is not an ancestor must
# each be red and name what is wrong; build artefacts next to the sources and
# a tree that is no git checkout must not be.
#
# Needs bash and git only.
set -uo pipefail

# sedi <expr> <file>: edit in place on GNU and BSD sed alike (BSD `sed -i` takes
# the expression as a backup suffix and leaves the file as it was), and refuse
# a perturbation that changed nothing.
sedi() {
    sed -e "$1" "$2" > "$2.sedi" || { echo "FATAL: sed failed on $2" >&2; exit 2; }
    if cmp -s "$2" "$2.sedi"; then echo "FATAL: perturbation '$1' changed nothing in $2" >&2; exit 2; fi
    mv -f "$2.sedi" "$2"
}

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
subject="$here/../../tools/check-opensc-pin.sh"
[[ -f "$subject" ]] || { echo "missing subject: $subject" >&2; exit 2; }
command -v git > /dev/null 2>&1 || { echo "no git" >&2; exit 2; }

work="$(mktemp -d /var/tmp/check-opensc-pin-selftest.XXXXXX)" || exit 2
trap 'rm -rf "$work"' EXIT

# The fixtures are committed with a fixed identity and none of the host's git
# configuration (signing, hooks, templates).
unset OPENSC_PIN_TREE OPENSC_PIN_UPSTREAM_BASE OPENSC_PIN_EXPECTED_DELTA
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME=s GIT_AUTHOR_EMAIL=s@e GIT_COMMITTER_NAME=s GIT_COMMITTER_EMAIL=s@e

# What the fixture layer is expected to differ from its base by: the five
# driver files the gate looks for, one header and one build file. It holds
# every file of the gate's driver list, since a layer without one of them is
# the case of a tree without the driver.
delta='src/libopensc/Makefile.am
src/libopensc/card-srbeid2.c
src/libopensc/pkcs15-srbeid2.c
src/libopensc/srbeid2-iface.c
src/libopensc/srbeid2-pin.c
src/libopensc/srbeid2-sdo.c
src/sm/sm-eac.h'

# The files the bound branch differs from upstream by: the set the gate ships
# with. A fixture layer of exactly these files passes on the shipped set alone.
# This list and EXPECTED_DELTA in tools/check-opensc-pin.sh move together on
# purpose: a pin bump that changes one and not the other turns this self-test
# red.
shipped_delta='.gitignore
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

fatal() { echo "FATAL: $*" >&2; exit 2; }

# tree <dir> [without <path> | with <path>] -- a fixture repository: the
# upstream commit, then the layer of the files in `layer` (default: `delta`).
# `without` leaves one expected path out of the layer, `with` makes the layer
# touch one upstream file more. Sets `base` to the upstream commit.
tree() {
    local dir="$1" mode="${2:-}" arg="${3:-}" p
    mkdir -p "$dir/src/libopensc" "$dir/src/sm" || fatal "cannot create $dir"
    git -c init.defaultBranch=main init -q "$dir" || fatal "git init failed in $dir"
    printf 'upstream\n' > "$dir/configure.ac"
    printf 'upstream\n' > "$dir/src/libopensc/Makefile.am"
    printf 'upstream\n' > "$dir/src/libopensc/ctx.c"
    printf 'upstream\n' > "$dir/src/libopensc/card-edo.c"
    printf 'upstream\n' > "$dir/src/sm/sm-eac.h"
    printf '*.o\nMakefile.in\n' > "$dir/.gitignore"
    git -C "$dir" add -A && git -C "$dir" commit -q -m upstream || fatal "upstream commit failed in $dir"
    base="$(git -C "$dir" rev-parse HEAD)" || fatal "no upstream commit in $dir"
    while IFS= read -r p; do
        [[ "$mode" == without && "$p" == "$arg" ]] && continue
        mkdir -p "$(dirname -- "$dir/$p")" || fatal "cannot create the directory of $p"
        if [[ -f "$dir/$p" ]] && grep -q upstream "$dir/$p"; then
            sedi 's/upstream/layer/' "$dir/$p"
        else
            printf 'layer\n' >> "$dir/$p"
        fi
    done <<< "${layer:-$delta}"
    [[ "$mode" == with ]] && sedi 's/upstream/layer/' "$dir/$arg"
    git -C "$dir" add -A && git -C "$dir" commit -q -m layer || fatal "layer commit failed in $dir"
}

fails=0
reds=0
cases=0

# run <name> <expected-rc> <text the output must carry, or ''> <red|''> <tree> [args...]
# The gate is given the fixture's base and file set, never the shipped ones.
run() {
    local name="$1" want="$2" needle="$3" red="$4" dir="$5" got
    shift 5
    cases=$((cases + 1))
    OPENSC_PIN_TREE="$dir" OPENSC_PIN_UPSTREAM_BASE="$base" OPENSC_PIN_EXPECTED_DELTA="$delta" \
        bash "$subject" "$@" > "$work/out" 2>&1
    got=$?
    verdict "$name" "$want" "$needle" "$red" "$got"
}

# pinned <name> <expected-rc> <text the output must carry, or ''> <red|''> <tree>
# The gate is given the fixture's base and judges it by the file set it ships
# with.
pinned() {
    local name="$1" want="$2" needle="$3" red="$4" dir="$5" got
    cases=$((cases + 1))
    OPENSC_PIN_TREE="$dir" OPENSC_PIN_UPSTREAM_BASE="$base" bash "$subject" > "$work/out" 2>&1
    got=$?
    verdict "$name" "$want" "$needle" "$red" "$got"
}

# shipped <name> <expected-rc> <tree> [args...] -- the gate with its own
# constants; the caller judges $work/out.
shipped() {
    local dir="$3"
    shipped_name="$1" shipped_want="$2"
    shift 3
    cases=$((cases + 1))
    OPENSC_PIN_TREE="$dir" bash "$subject" "$@" > "$work/out" 2> "$work/err"
    shipped_got=$?
}

# flaw <what> -- the output of a `shipped` run is not what it should be.
flaw() {
    echo "selftest: $1" >> "$work/out"
    shipped_got=99
}

verdict() {
    local name="$1" want="$2" needle="$3" red="$4" got="$5"
    if [[ "$got" -eq "$want" ]] && { [[ -z "$needle" ]] || grep -qF -- "$needle" "$work/out"; }; then
        printf '  ok    %-66s rc=%s\n' "$name" "$got"
        [[ -n "$red" ]] && reds=$((reds + 1))
    else
        printf '  FAIL  %-66s rc=%s want=%s%s\n' "$name" "$got" "$want" "${needle:+ with '$needle'}"
        sed 's/^/          /' "$work/out"
        fails=$((fails + 1))
    fi
}

# case_1 -- the layer is exactly the shipped set and the working tree is clean.
layer="$shipped_delta" tree "$work/case_1"
pinned "case_1 the shipped layer on a clean tree passes" 0 "" "" "$work/case_1"

# case_1a -- the shipped layer without the interface helpers of the driver,
# which the driver cannot be linked without.
layer="$shipped_delta" tree "$work/case_1a" without src/libopensc/srbeid2-iface.c
pinned "case_1a a layer without src/libopensc/srbeid2-iface.c is reported" 1 \
    "(b) src/libopensc/srbeid2-iface.c is an expected file" red "$work/case_1a"

# case_1b -- the shipped layer without the unit test of those helpers.
layer="$shipped_delta" tree "$work/case_1b" without src/tests/unittests/srbeid2-iface.c
pinned "case_1b a layer without src/tests/unittests/srbeid2-iface.c is reported" 1 \
    "(b) src/tests/unittests/srbeid2-iface.c is an expected file" red "$work/case_1b"

# case_2 -- the bound commit does not carry the driver.
tree "$work/case_2" without src/libopensc/card-srbeid2.c
run "case_2 a tree without the driver is reported" 1 \
    "(a) src/libopensc/card-srbeid2.c" red "$work/case_2"

# case_3 -- the layer changes a file nobody expects it to change.
tree "$work/case_3" with src/libopensc/card-edo.c
run "case_3 a file more than the expected set is reported" 1 \
    "(b) src/libopensc/card-edo.c" red "$work/case_3"

# case_4 -- the layer leaves an expected file as upstream has it.
tree "$work/case_4" without src/sm/sm-eac.h
run "case_4 a file less than the expected set is reported" 1 \
    "(b) src/sm/sm-eac.h" red "$work/case_4"

# case_5 -- a tracked source file edited after checkout: what is compiled is
# not what is bound.
tree "$work/case_5"
sedi 's/upstream/edited/' "$work/case_5/src/libopensc/ctx.c"
run "case_5 a modified tracked source file is reported" 1 \
    "(c) src/libopensc/ctx.c" red "$work/case_5"

# case_6 -- a source file dropped into the tree.
tree "$work/case_6"
printf 'copied in\n' > "$work/case_6/src/libopensc/x.c"
run "case_6 an untracked source file is reported" 1 \
    "(c) src/libopensc/x.c" red "$work/case_6"

# case_7 -- what a build leaves behind is not source. The tree ignores x.o and
# Makefile.in, so they never reach the gate; x.lo is not ignored, and passes
# only because the gate looks at source files alone.
tree "$work/case_7"
printf 'object\n' > "$work/case_7/src/libopensc/x.o"
printf 'generated\n' > "$work/case_7/src/libopensc/Makefile.in"
printf 'generated\n' > "$work/case_7/src/libopensc/x.lo"
run "case_7 untracked build artefacts pass" 0 "" "" "$work/case_7"

# case_8 -- the base is a commit of another history.
tree "$work/case_8"
base="$(git -C "$work/case_8" commit-tree -m other "$(git -C "$work/case_8" mktree < /dev/null)")" \
    || fatal "cannot create an unrelated commit"
run "case_8 a base that is not an ancestor is reported" 1 \
    "(b) $base" red "$work/case_8"

# case_9 -- sources unpacked without a .git, inside some other repository's
# checkout, as a package build lays them out: nothing to judge, and said so.
tree "$work/case_9"
mkdir -p "$work/case_9/unpacked/src/libopensc"
printf 'upstream\n' > "$work/case_9/unpacked/src/libopensc/ctx.c"
run "case_9 a tree that is no git checkout is skipped" 0 "skipped" "" "$work/case_9/unpacked"

# case_10 -- the base the gate ships with, printed.
shipped "case_10 --print-upstream-base prints one commit id" 0 "$work/case_1" --print-upstream-base
shipped_base="$(cat "$work/out")"
[[ "$shipped_base" =~ ^[0-9a-f]{40}$ ]] || flaw "not a commit id"
verdict "$shipped_name" "$shipped_want" "" "" "$shipped_got"

# case_11 -- the same where there is no checkout: the caller must get the
# commit id, not the notice that the gate was skipped.
shipped "case_11 --print-upstream-base without a git checkout" 0 "$work/case_9/unpacked" --print-upstream-base
[[ "$shipped_base" =~ ^[0-9a-f]{40}$ && "$(cat "$work/out")" == "$shipped_base" ]] || flaw "not the commit id"
verdict "$shipped_name" "$shipped_want" "" "" "$shipped_got"

if [[ "$fails" -eq 0 ]]; then
    echo "selftest: $cases cases, $reds red-proved"
    exit 0
fi
echo "check-opensc-pin selftest: $fails case(s) failed"
exit 1
