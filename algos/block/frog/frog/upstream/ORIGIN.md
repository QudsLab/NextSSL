# ORIGIN: frog

- https://ftp.nic.funet.fi/pub/crypt/cryptography/symmetric/frog/frog.c sha256 064b83a1e07baa9dabec00b1039dac737f80fb04b090e992cb21e982b50fb83c
- files byte-identical; compat/std_defs.h is ours (types and rotate/byte helpers, plus get_key/get_block/put_block: the package does not contain them, they are a reconstruction that copies the key and block bytes unchanged; no test vectors exist, so the byte order is unproven)
