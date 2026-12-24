# ponic-1280: upstream

- Upstream: https://ehash.isec.tugraz.at/uploads/2/2e/Ponic_1280.zip
- Sha256: 0250329b8cad95938e5190e24117212e99e44b0ac996b6be9efa12ce5331b015
- License: NOASSERTION: no separate license file in the upstream
- Files: `Ponic.c` -> `Ponic.c`, `SHA3api_ref.h` -> `SHA3api_ref.h`. Modified (portability only): `Ponic.c`: `    hashval[i] = (superstep(lfsr_data)^(superstep(lfsr_data)<<1)^(superstep(lfsr_data)<<2)^(superstep(lfsr_data)<<3)^                   (superstep(lfsr_data)<<4)^(superstep(lfsr_data)<<5)^(superstep(lfsr_data)<<6)^(superstep(lfsr_data)<<7));` -> `    { int bit; hashval[i] = 0; for (bit = 0; bit < 8; bit++) hashval[i] ^= (BitSequence)(superstep(lfsr_data)<<bit); } /* NextSSL: order fixed, bit 0 first */`, `x[7]+x[8]+x[9]]>>1` -> `x[7]+x[8]+x[9]) & 255]>>1`, `return (sbox0[x[0]` -> `return (sbox0[(x[0]`.
- Algorithm: PONIC (SHA-3 submission material of the SHA-3 Zoo), 1280-bit state, 512-bit digest. Spec: https://ehash.isec.tugraz.at/wiki/Ponic
- Byte order: the byte arrays are passed to the upstream functions as they are
