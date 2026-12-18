#!/bin/sh
# Builds the XMSS reference code with our receiver and times whole signatures.
# Usage: run.sh [core]   (x86-64 Linux; needs git, gcc and OpenSSL headers)
set -e
here=$(cd "$(dirname "$0")" && pwd)
commit=171ccbd26f098542a67eb5d2b128281c80bd71a6
[ -d xmss-reference ] || git clone -q https://github.com/XMSS/xmss-reference.git
cd xmss-reference
git checkout -q "$commit" -- . && git apply "$here/record_anc.patch"
cp "$here/delta.c" test/delta.c
src="params.c hash.c fips202.c hash_address.c randombytes.c wots.c xmss.c xmss_core_fast.c xmss_commons.c utils.c"
gcc -O3 -Wall -Wextra -o test/delta $src test/delta.c -lcrypto
taskset -c "${1:-3}" test/delta
