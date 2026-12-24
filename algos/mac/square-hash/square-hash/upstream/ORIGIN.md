# square-hash: specification

M. Etzel, S. Patel, Z. Ramzan: Square Hash: Fast Message Authentication via Optimized Universal Hash Functions (CRYPTO 1999). h = (sum (m_i + x_i)^2 mod p) mod 2^l with l = 32, p = 2^32 + 15.

Published only as a description; `glue.rs` implements it. The URL and SHA-256 of the document are in algo.toml.
