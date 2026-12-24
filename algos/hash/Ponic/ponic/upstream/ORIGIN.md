# ponic: upstream

- Upstream: https://ehash.isec.tugraz.at/uploads/6/61/PonicReference.zip
- Sha256: f195198132197fdb9e08a833a5a1760d351123d5a21610694cf00eb767e9d3f2
- License: NOASSERTION: no separate license file in the upstream
- Files: `Ponic.c` -> `Ponic.c`, `SHA3api_ref.h` -> `SHA3api_ref.h`. Modified (portability only): `Ponic.c`: `    hashval[i] = (superstep(lfsr_data)^(superstep(lfsr_data)<<1)^(superstep(lfsr_data)<<2)^(superstep(lfsr_data)<<3)^                   (superstep(lfsr_data)<<4)^(superstep(lfsr_data)<<5)^(superstep(lfsr_data)<<6)^(superstep(lfsr_data)<<7));` -> `    { int bit; hashval[i] = 0; for (bit = 0; bit < 8; bit++) hashval[i] ^= (BitSequence)(superstep(lfsr_data)<<bit); } /* NextSSL: order fixed, bit 0 first */`, `x[3]+x[4]+x[5]]>>1` -> `x[3]+x[4]+x[5]) & 255]>>1`, `return (sbox0[x[0]` -> `return (sbox0[(x[0]`.
- Algorithm: PONIC (SHA-3 submission material of the SHA-3 Zoo), 768-bit state, 512-bit digest. Spec: https://ehash.isec.tugraz.at/wiki/Ponic
- Byte order: the byte arrays are passed to the upstream functions as they are
