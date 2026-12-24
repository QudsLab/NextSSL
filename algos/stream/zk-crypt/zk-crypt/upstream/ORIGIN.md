# zk-crypt: upstream

- Upstream: https://www.ecrypt.eu.org/stream/p2ciphers/zkcrypt/zkcrypt_p2source.zip
- Sha256: 9ffbc4a5b675eacb578998350b25854cf7396672ada1ea460d7d3a7e003c6d5f
- License: NOASSERTION: no separate license file in the upstream
- Files: `ZKengine.c` -> `ZKengine.c`, `ZKengine.h` -> `ZKengine.h`, `ZKdef.h` -> `ZKdef.h`, `ecrypt-sync.h` -> `ecrypt-sync.h`, `ecrypt-portable.h` -> `ecrypt-portable.h`, `ecrypt-config.h` -> `ecrypt-config.h`, `ecrypt-machine.h` -> `ecrypt-machine.h`. Modified (portability only): `ZKengine.h`: `DWORD initOptions;` -> `static DWORD initOptions = ZK_OPTI_SUPER;`; `ZKengine.c`: `static BYTE F3, F4` -> `static #if defined(_MSC_VER) 	__declspec(thread) #else 	__thread #endif 	BYTE F3, F4`, `static DWORD lclMACstorage` -> `static #if defined(_MSC_VER) 	__declspec(thread) #else 	__thread #endif 	DWORD lclMACstorage`.
- Algorithm: ZK-Crypt (eSTREAM phase 2), 160-bit key, 160-bit IV. Spec: https://www.ecrypt.eu.org/stream/zkcrypt.html
- Byte order: the byte arrays are passed to the upstream functions as they are
- The result files ZK_KEY1..5_RES.txt of the package do not come from this version of the code: no option, key size or restart of the engine gives them, so they are not used as vectors.
- Modified (undefined behaviour): `cycleClock` reads `topClockRes`, `midClockRes` and `botClockRes` without setting them when the P clock is not active, so the output depended on the compiler. They start at 0 here (no output from a bank that is not clocked). This may differ from what the authors ran.
