# e0: upstream

- Upstream: https://github.com/edderick/E0_Python
- Commit: 68baff1e8629720807dcbc5fda807d1947862866
- License: MIT (LICENSE in this folder)
- Files: `StateMachine.py` -> `StateMachine.py`, `Component.py` -> `Component.py`, `state_machine_test.py` -> `state_machine_test.py`, `sampledata4.txt` -> `sampledata4.txt`. The originals are kept unmodified; the C port is in shim.c (owner decision 2026-11-08: tier candidate until an independent review).
- Algorithm: E0 (Bluetooth BR/EDR encryption), 128-bit constrained key, device address and clock as nonce. Spec: https://www.bluetooth.com/specifications/specs/core-specification/
- Byte order: key: Kc'; nonce: device address (6 bytes) and clock (26 bits, then 6 zero bits), in the byte order of the upstream test; first key stream bit = most significant bit
- One clock value encrypts one packet, so the message is at most 344 bytes.
