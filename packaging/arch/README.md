# Arch packaging — librescrs-middleware

The `PKGBUILD` in this directory is **release-shaped**: it clones the signed
release tag (`git+https://github.com/LibreSCRS/LibreMiddleware.git#tag=$pkgver?signed`)
and makepkg verifies the tag's signature against `validpgpkeys`, the LibreSCRS
release key published in `KEYS`. That signature is the integrity check for the
project's own source, so its `sha256sums` entry is `SKIP`; the two pinned
vendored trees (OpenSC from the project's OpenSC branch, curl from upstream)
are archives of fixed commits and carry real checksums. Nothing in the recipe changes at tag time.

## Release build (after the `5.0.0` tag exists)

```sh
cd packaging/arch
gpg --import ../../KEYS   # once: makepkg checks the tag against this key
makepkg -si
```

When a submodule moves, refresh the matching pin and its checksum in the
second or third `source=()` entry (`makepkg -g` prints the new sums).
The `check-recipe` gate (LibreSCRS/ci, run on every push) refuses a pin that is not the gitlink and an
archive without a real checksum, on every push.

## Local dogfood build (no remote, no tag — build from this checkout)

The release `PKGBUILD` fetches three tarballs (the project's own release
asset + the two pinned vendored trees it lays over it). The dogfood recipe must
mirror that **multi-source** structure, not collapse it into one: makepkg's
`git+file://` VCS handler does **not** fetch git submodules (see
`/usr/share/makepkg/source/git.sh` — it has no submodule handling at all), so a
single `git+file://` clone of this repo leaves `thirdparty/opensc-source/` and
`thirdparty/curl-source/` empty; `build()` then dies at OpenSC's `./bootstrap`,
and configuration dies earlier still with `No download info given for
'curl_external'`.

So the dogfood recipe supplies each pinned tree as its own **local git
source**, named `OpenSC-<fullhash>` and `curl-<fullhash>` so their clones land
at `$srcdir/OpenSC-0d6a617e14112fa28a1d893fe19b724bf03cda30` and
`$srcdir/curl-01346829096c61b372692f6dc43ffa778c6caccd` — exactly the
directories the release `prepare()` already copies into
`thirdparty/opensc-source` and `thirdparty/curl-source`. Because the source
dirs are named to match what `prepare()` and the four phase `cd` lines already
expect, **neither `prepare()` nor any phase function needs editing** — only the
`source`/`sha256sums` arrays are swapped for local git equivalents.

This assumes the project's OpenSC branch (LibreSCRS/OpenSC — not upstream
OpenSC/OpenSC, which does not have the pinned commit) and upstream curl
(curl/curl) are cloned as **siblings** of this repo at `../OpenSC` and
`../curl`, with the pinned commits reachable offline (verify with
`git -C ../OpenSC cat-file -t
0d6a617e14112fa28a1d893fe19b724bf03cda30` and `git -C ../curl cat-file -t
01346829096c61b372692f6dc43ffa778c6caccd`). If your clones live elsewhere,
adjust the `git+file://` paths accordingly.

The curl source is listed here for the first time. The two-entry recipe this
section used to carry named OpenSC only, so `thirdparty/curl-source` stayed
empty and configuration could not have reached `build()` at all — the third
entry is what `prepare()` has always looked for. It has not yet been exercised
end to end in a clean chroot; do that before relying on it.

```sh
# from the LibreMiddleware repo root
REPO="$(git rev-parse --show-toplevel)"
mkdir -p /var/tmp/lm-arch && cp packaging/arch/PKGBUILD /var/tmp/lm-arch/
cd /var/tmp/lm-arch
# Replace the three-entry release source=()/sha256sums=() arrays (both are
# MULTI-LINE) with local-git equivalents using the range form `/^source=(/,/^)/c\…`
# so the WHOLE array is replaced (a single-line s### would only touch the
# first line and corrupt the array). Source 1 is this repo named
# LibreMiddleware (matches the phase `cd` lines); sources 2 and 3 are
# the sibling OpenSC and curl clones pinned to the submodule commits and
# named OpenSC-<hash> / curl-<hash> (matching prepare()'s copy dirs) so
# prepare() is unchanged.
sed -i \
  -e "/^source=(/,/^)/c\\source=(\"LibreMiddleware::git+file://$REPO\"\n        \"OpenSC-0d6a617e14112fa28a1d893fe19b724bf03cda30::git+file://$REPO/../OpenSC#commit=0d6a617e14112fa28a1d893fe19b724bf03cda30\"\n        \"curl-01346829096c61b372692f6dc43ffa778c6caccd::git+file://$REPO/../curl#commit=01346829096c61b372692f6dc43ffa778c6caccd\")" \
  -e "/^sha256sums=(/,/^)/c\\sha256sums=('SKIP' 'SKIP' 'SKIP')" \
  PKGBUILD
makepkg -si
```

> Why this works: the PKGBUILD `cd`s into `$srcdir/LibreMiddleware`
> in all four phase functions, and `prepare()` copies `../OpenSC-0d6a617e1…`
> and `../curl-013468290…` into `thirdparty/opensc-source` and
> `thirdparty/curl-source`. The first git source checks out to exactly
> `$srcdir/LibreMiddleware`; the second and third, named
> `OpenSC-0d6a617e1…` and `curl-013468290…`, check out to
> `$srcdir/OpenSC-0d6a617e1…` and `$srcdir/curl-013468290…` — precisely where
> `prepare()` looks. makepkg does NOT carry submodules, so these explicit
> extra sources are what make the vendored trees present for the static
> builds. Both arrays stay three-element, so `sha256sums` is three `'SKIP'`s.

## What the package contains

`cmake --install` lays down (under `/usr`):

- `lib/libLibreSCRS_*.so` — the core shared libraries
- `lib/librescrs/plugins/*.so` — card plugins (rs-eid, eu-vrc, rs-health,
  emrtd, pkcs15, opensc)
- `include/LibreSCRS/**` — public SDK headers
- `lib/cmake/LibreMiddleware/**` — the CMake config package
- `share/librescrs/certificates/**` — bundled CA trust anchors

The package installs **no PKCS#11 module and no p11-kit registration**:
PKCS#11-aware applications reach a card through the card agent's provider,
which the agent's own package registers.

OpenSSL (libcrypto) is **statically bundled** (`thirdparty/openssl-3.5.8`) and
is not a runtime dependency. The vendored OpenSC — the project's branch over an
upstream commit — is built as a static archive and linked in; there is no
`system libopensc` dependency.
