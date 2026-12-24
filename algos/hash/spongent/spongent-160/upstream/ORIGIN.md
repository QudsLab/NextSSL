# spongent-160: upstream

- Upstream: https://github.com/sancus-tee/libspongent
- Commit: 6bc8cc5ee557d3a583cafa7162b0b9739bd136ce
- License: LicenseRef-scancode-public-domain: no separate license file in the upstream
- Files: `spongent.cpp` -> `spongent.cpp`, `spongent.h` -> `spongent.h`, `config.h` -> `config.h`. Modified (portability only): `spongent.h`: `#define SW_RATE       16` -> `#define SW_RATE       SPONGENT_RATE`, `(MIN_CAPACITY + SW_RATE + 2)` -> `(MIN_CAPACITY + SW_RATE + SPONGENT_FRAMING)`, `#define rate        (SW_RATE + 2)` -> `#define rate        (SW_RATE + SPONGENT_FRAMING)`, `#if MIN_WIDTH <= 88 ` -> `#if defined(SPONGENT_WIDTH) #define WIDTH   SPONGENT_WIDTH #define nRounds SPONGENT_ROUNDS #define version SPONGENT_VERSION  #elif MIN_WIDTH <= 88 `; `config.h`: `#define SPONGENT_SECURITY 128 ` -> `#ifndef SPONGENT_SECURITY #define SPONGENT_SECURITY 128 #endif `, `#define SPONGENT_KEY_SIZE 16` -> `#define SPONGENT_KEY_SIZE (SPONGENT_SECURITY / 8)`; `spongent.cpp`: `while(byteind!=R_SizeInBytes)` -> `while(byteind < R_SizeInBytes - 1)`, `state->messageblock[byteind] = 0x01;` -> `state->messageblock[byteind] = 0x80;`.
- Algorithm: SPONGENT-160 (CHES 2011), width 176, rate 16. Spec: https://doi.org/10.1007/978-3-642-23951-9_21
- Byte order: the byte arrays are passed to the upstream functions as they are
- Changes: rate, width, rounds and version come from build defines (the framing bits of SpongeWrap are off for the plain hash), and Pad() no longer writes one byte past the message block. The hash pads with 0x80 as the designers' code does; libspongent changed that bit to 0x01, and only the original matches the published digests
