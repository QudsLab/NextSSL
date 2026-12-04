# ORIGIN: michael-mic

- source: Linux kernel `crypto/michael_mic.c` (Michael MIC, IEEE 802.11i/TKIP), Copyright (c) 2004 Jouni Malinen
- repo: https://github.com/torvalds/linux, tag v6.12, commit adc218676eef25575469234709c2d87185ca223a
- file sha256: bcaa9766ce92bc5caf3a57b9ea2c61156786e5290b166a4f0e95bc4083e58de0 (byte-identical copy)
- license: GPL-2.0-only (SPDX line in the file); upstream/LICENSE is LICENSES/preferred/GPL-2.0 of the same tag, verbatim
- the file is compiled UNMODIFIED: shim.c `#include`s it, after compat/kernel/ provides the few kernel API names it uses
  (shash types, rol32/ror32, unaligned helpers, module macros). Those compat headers are NextSSL code, not upstream.
