#!/usr/bin/env bash
# A private, user-writable installation for offline regression testing.
set -euo pipefail
: "${PREFIX:?Set PREFIX to an absolute installation directory}"
[[ "$PREFIX" = /* ]]
build=$(mktemp -d)
trap 'rm -rf -- "$build"' EXIT
cd "$build"
tarball=suricata-7.0.15.tar.gz
curl --fail --retry 4 --location "https://www.openinfosecfoundation.org/download/$tarball" -o "$tarball"
echo "477d7bbae3474d433d351e73adbb0145878f1f921fae3aa9c898e25dba699c4e  $tarball" | sha256sum -c -
tar -xzf "$tarball"
cd suricata-7.0.15
rustup toolchain install 1.85.1 --profile minimal
export RUSTUP_TOOLCHAIN=1.85.1
export CARGO_PROFILE_RELEASE_OPT_LEVEL=1
CFLAGS="-O1 -g0" ./configure --prefix="$PREFIX" --disable-gccmarch-native
make -j2
make install
make install-conf
