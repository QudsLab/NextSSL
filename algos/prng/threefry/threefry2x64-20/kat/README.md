# KAT provenance: threefry2x64-20

- `kat.json`: the 3 `threefry2x64 20` lines of Random123 `tests/kat_vectors` (https://github.com/DEShawResearch/random123@9545ff6413f258be2f04c1d319d99aaef7521150): ctr = key = 0, ctr = key = all ones, ctr/key = hex digits of pi.
- Words become bytes little-endian; seed = the 2 counter words then the 2 key words.
