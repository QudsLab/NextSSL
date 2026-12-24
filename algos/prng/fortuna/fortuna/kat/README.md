# KAT: fortuna

seed_hex, out_hex: computed with Python hashlib SHA-256 and `cryptography` AES-256 from the libtomcrypt Fortuna steps (update_seed, ready = reseed from pool 0, read with a little-endian IV counter). No published Fortuna vectors exist for libtomcrypt.
