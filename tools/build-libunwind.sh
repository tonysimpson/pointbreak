#!/bin/sh
# Builds libunwind into /usr/local, in the cibuildwheel container. The
# distribution's libunwind-ptrace.a can't be linked into a shared library.
set -eux

VERSION=1.8.3
SHA256=be30d910e67f58d82e753231f1357f326a1a088acf126b21ff77e60aab19b90b

cd "$(mktemp -d)"
curl -fsSLo libunwind.tar.gz "https://github.com/libunwind/libunwind/releases/download/v$VERSION/libunwind-$VERSION.tar.gz"
echo "$SHA256  libunwind.tar.gz" | sha256sum -c -
tar xzf libunwind.tar.gz
cd "libunwind-$VERSION"
./configure --prefix=/usr/local --disable-minidebuginfo --disable-zlibdebuginfo --disable-tests --disable-documentation
make -j"$(getconf _NPROCESSORS_ONLN)" install
