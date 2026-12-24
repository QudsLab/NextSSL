# frodo-ccs16: upstream

- Source: https://github.com/lwe-frodo/lwe-frodo
- Commit: 6f9adeaa69305e518967bddcc12b013e83025d25
- License: MIT
- Files: verbatim
- Modified (portability only): `lwe_noise.c`: the packed bit-field struct of three bytes is read with shifts. With the Windows ABI the struct had 4 bytes, so the code read other bits and past the buffer. GCC and Clang on Linux give the same output before and after the change.
