#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."

FUZZ_SECONDS="${FUZZ_SECONDS:-15}"
SOAK_DURATION="${SOAK_DURATION:-60}"

mkdir -p reports/fuzz-corpus reports/fuzz-artifacts reports/oss-fuzz
cp -f fuzz/corpus/* reports/fuzz-corpus/ 2>/dev/null || true

# Build both OSS-Fuzz targets (parser_fuzz + http_fuzz) via the OSS-Fuzz build script
OUT="$PWD/reports/oss-fuzz" WORK="$PWD/reports/oss-fuzz-work" \
    CC=clang \
    CFLAGS="-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all" \
    LIB_FUZZING_ENGINE="-fsanitize=fuzzer" \
    bash fuzz/oss-fuzz-build.sh

"$PWD/reports/oss-fuzz/parser_fuzz" -dict="$PWD/reports/oss-fuzz/parser_fuzz.dict" \
    -max_total_time="$FUZZ_SECONDS" -max_len=8192 -timeout=5 \
    -artifact_prefix=reports/fuzz-artifacts/parser- reports/fuzz-corpus

"$PWD/reports/oss-fuzz/http_fuzz" -dict="$PWD/reports/oss-fuzz/http_fuzz.dict" \
    -max_total_time="$FUZZ_SECONDS" -max_len=8192 -timeout=5 \
    -artifact_prefix=reports/fuzz-artifacts/http- reports/fuzz-corpus

clang -std=c11 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined \
    -Iinclude -isystem mbedtls/include -D_GNU_SOURCE src/*.c \
    mbedtls/library/libmbedtls.a mbedtls/library/libmbedx509.a mbedtls/library/libmbedcrypto.a \
    -lnghttp2 -lssl -lcrypto -lz -ldl -lpthread -rdynamic -o reports/syzygy-asan

SYZYGY_BIN="$PWD/reports/syzygy-asan" "${PYTHON:-.venv/bin/python}" \
    tests/sanitizers/soak.py --duration "$SOAK_DURATION" --workers 2
