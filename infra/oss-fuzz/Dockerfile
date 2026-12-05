# Copyright 2026 Google LLC / Syzygy Authors
# SPDX-License-Identifier: Apache-2.0 OR MIT
FROM gcr.io/oss-fuzz-base/base-builder:latest

RUN apt-get update && apt-get install -y --no-install-recommends \
    make pkg-config python3 zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

RUN git clone --depth 1 --recurse-submodules --shallow-submodules \
    https://github.com/benslimanh/syzygy.git $SRC/syzygy

WORKDIR $SRC/syzygy
RUN cp $SRC/syzygy/fuzz/oss-fuzz-build.sh $SRC/build.sh && chmod +x $SRC/build.sh
