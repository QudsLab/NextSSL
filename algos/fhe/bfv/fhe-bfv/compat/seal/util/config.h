// NextSSL build configuration (not upstream): stands in for the config.h CMake generates from config.h.in.
// Portable C++ paths only (no intrinsics), no zlib/zstd/HEXL/GSL, default PRNG Blake2xb.
#pragma once

#define SEAL_VERSION "4.7.3"
#define SEAL_VERSION_MAJOR 4
#define SEAL_VERSION_MINOR 7
#define SEAL_VERSION_PATCH 3

#define SEAL_USE_STD_BYTE
#define SEAL_USE_IF_CONSTEXPR
#define SEAL_USE_MAYBE_UNUSED
#define SEAL_USE_NODISCARD
#define SEAL_THROW_ON_TRANSPARENT_CIPHERTEXT
#define SEAL_DEFAULT_PRNG Blake2xb
