#!/usr/bin/env bash
# OSS-Fuzz build entrypoint for Syzygy (builds both parser_fuzz and http_fuzz).
# Compatible with Google OSS-Fuzz container environment ($CC, $CFLAGS,
# $LIB_FUZZING_ENGINE, $SRC, $OUT, $WORK) as well as standalone local runs.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

: "${CC:=clang}"
: "${CFLAGS:=-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined}"
: "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${OUT:=/tmp/syzygy-oss-fuzz-out}"
: "${WORK:=/tmp/syzygy-oss-fuzz-work}"

mkdir -p "$OUT" "$WORK/objs_parser" "$WORK/objs_http" "$WORK/seed_corpus"

COMMON_INC=(-std=c11 "-I${ROOT}/include" -isystem "${ROOT}/mbedtls/include" -D_GNU_SOURCE)
COV_FLAG=()
if [[ "$CFLAGS" != *"fuzzer"* && "$LIB_FUZZING_ENGINE" == *"-fsanitize=fuzzer"* ]]; then
    COV_FLAG=(-fsanitize=fuzzer-no-link)
fi
read -r -a CFLAGS_ARR <<< "$CFLAGS"
read -r -a FUZZ_ENG_ARR <<< "$LIB_FUZZING_ENGINE"

echo "[oss-fuzz] building parser_fuzz -> ${OUT}/parser_fuzz"
"$CC" "${CFLAGS_ARR[@]}" "${COV_FLAG[@]}" "${COMMON_INC[@]}" -c "${ROOT}/fuzz/parser_fuzz.c" -o "${WORK}/objs_parser/parser_fuzz.o"
"$CC" "${CFLAGS_ARR[@]}" "${COV_FLAG[@]}" "${COMMON_INC[@]}" -c "${ROOT}/src/parser.c"       -o "${WORK}/objs_parser/parser.o"
"$CC" "${CFLAGS_ARR[@]}" "${FUZZ_ENG_ARR[@]}" \
    "${WORK}/objs_parser/parser_fuzz.o" \
    "${WORK}/objs_parser/parser.o" \
    -o "${OUT}/parser_fuzz" -lz

echo "[oss-fuzz] building http_fuzz -> ${OUT}/http_fuzz"
"$CC" "${CFLAGS_ARR[@]}" "${COV_FLAG[@]}" "${COMMON_INC[@]}" -c "${ROOT}/fuzz/http_fuzz.c"   -o "${WORK}/objs_http/http_fuzz.o"
"$CC" "${CFLAGS_ARR[@]}" "${COV_FLAG[@]}" "${COMMON_INC[@]}" -c "${ROOT}/src/parser.c"       -o "${WORK}/objs_http/parser.o"
"$CC" "${CFLAGS_ARR[@]}" "${COV_FLAG[@]}" "${COMMON_INC[@]}" -c "${ROOT}/src/path.c"         -o "${WORK}/objs_http/path.o"
"$CC" "${CFLAGS_ARR[@]}" "${FUZZ_ENG_ARR[@]}" \
    "${WORK}/objs_http/http_fuzz.o" \
    "${WORK}/objs_http/parser.o" \
    "${WORK}/objs_http/path.o" \
    -o "${OUT}/http_fuzz" -lz

# Copy dictionaries & libFuzzer options
cp "${ROOT}/fuzz/http.dict"          "${OUT}/parser_fuzz.dict"
cp "${ROOT}/fuzz/http.dict"          "${OUT}/http_fuzz.dict"
cp "${ROOT}/fuzz/parser_fuzz.options" "${OUT}/parser_fuzz.options"
cp "${ROOT}/fuzz/http_fuzz.options"   "${OUT}/http_fuzz.options"

# Assemble seed corpus archive from fuzz/corpus + canonical HTTP seeds
rm -rf "${WORK}/seed_corpus" && mkdir -p "${WORK}/seed_corpus"
if [[ -d "${ROOT}/fuzz/corpus" ]]; then
    cp -f "${ROOT}/fuzz/corpus/"* "${WORK}/seed_corpus/" 2>/dev/null || true
fi
printf 'GET /index.html HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\n\r\n' \
    > "${WORK}/seed_corpus/seed_get"
printf 'GET /ok.txt HTTP/1.1\r\nHost: localhost\r\nRange: bytes=0-1\r\n\r\n' \
    > "${WORK}/seed_corpus/seed_range"
printf 'POST /_admin/cache-purge HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n' \
    > "${WORK}/seed_corpus/seed_chunked"
printf 'GET /../etc/passwd HTTP/1.1\r\nHost: localhost\r\n\r\n' \
    > "${WORK}/seed_corpus/seed_traversal"
printf 'HEAD /sub/ HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: "1-2"\r\n\r\n' \
    > "${WORK}/seed_corpus/seed_head"

python3 - "${WORK}/seed_corpus" "${OUT}" <<'PY'
import pathlib, sys, zipfile

seed_dir = pathlib.Path(sys.argv[1])
out_dir = pathlib.Path(sys.argv[2])
for target in ("parser_fuzz", "http_fuzz"):
    zpath = out_dir / f"{target}_seed_corpus.zip"
    with zipfile.ZipFile(zpath, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for f in sorted(seed_dir.iterdir()):
            if f.is_file():
                zf.write(f, arcname=f.name)
PY

echo "[oss-fuzz] packaged parser_fuzz and http_fuzz artifacts in ${OUT}"
