# Vendored zstd (the ONLY third-party code in SnapKit)

- Source: official release https://github.com/facebook/zstd/releases/download/v1.5.7/zstd-1.5.7.tar.gz
- SHA-256 of the tarball: eb33e51f49a15e023950cd7825ca74a4a2b43db8354825ac24fc1b7ee09e6fa3 (matches the official .sha256 file)
- Copied unchanged: lib/common, lib/compress, lib/decompress, lib/zstd.h, lib/zstd_errors.h, lib/zdict.h, LICENSE, COPYING, README.md
- Left out: lib/decompress/huf_decompress_amd64.S (GNU assembler for Linux/macOS; built with ZSTD_DISABLE_ASM instead),
  dictBuilder, legacy, deprecated, programs, tests.
- Licence used: BSD (LICENSE). zstd is dual-licensed BSD / GPLv2; SnapKit uses it under the BSD licence.
  Copyright (c) Meta Platforms, Inc. and affiliates. All rights reserved.
- Built single-threaded (no ZSTD_MULTITHREAD) so it runs on Windows 7 32/64-bit; SnapKit runs its own worker threads.

Approved by Anis Ansari on 2026-12-13 as the single exception to the write-from-scratch rule.
