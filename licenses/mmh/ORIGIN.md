# mmh: specification

S. Halevi, H. Krawczyk: MMH: Software Message Authentication in the Gbit/Second Rates (FSE 1997). h = ((sum k_i m_i mod 2^64) mod (2^32 + 15)) mod 2^32.

Published only as a description; `glue.rs` implements it. The URL and SHA-256 of the document are in algo.toml.
