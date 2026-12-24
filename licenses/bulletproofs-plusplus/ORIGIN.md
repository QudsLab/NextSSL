# Origin

- Source: https://github.com/distributed-lab/bp-pp, commit da202240a230eebe4e59475a179ed0a76f9f7b5d (crate `bp-pp` 0.1.1 on crates.io)
- License: MIT (`LICENSE`)
- Change: the serde imports and derives are removed. They pull in the `ecdsa` part of k256 0.13, which needs a `signature`
  version that cannot stand next to the one the rest of the workspace uses. No protocol code is changed.
