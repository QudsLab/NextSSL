# Patches

None. The files in this directory are byte-identical to the upstream commit named in
`../algo.toml`. The exported symbol is renamed with a `-D` define in `../build.rs`
(prefix `nextssl__halfsiphash__`), not by editing the sources.

Round counts are the upstream defaults (cROUNDS 2, dROUNDS 4, also set explicitly in build.rs).
Upstream licence file used: LICENSE_CC0 (the repo also offers MIT / A2LLVM variants), stored as LICENSE.
