# madryga: verbatim upstream

- Upstream: https://github.com/jeffwatts/MadrygaJS
- Commit: c8259dcdd8cd469e0279458ec7a5a625fdeeafac
- License: NOASSERTION: no license text in the upstream; recorded, not granted
- Files: `madryga.js` -> `madryga.js`. The originals are kept unmodified; the C port is in shim.c (owner decision 2026-11-08: tier candidate until an independent review).
- Algorithm: Madryga (1984), 64-bit block, 64-bit key, 8 rounds. Spec: https://www.schneier.com/academic/archives/1998/09/cryptanalysis_of_mad.html
- Byte order: big-endian 64-bit block and key
- The row of the plan named another repository whose code is TEA, not Madryga; this one implements Madryga. No published vector was found.
