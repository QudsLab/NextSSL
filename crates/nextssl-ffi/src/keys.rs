//! Key containers (SubjectPublicKeyInfo / PKCS#8, DER / PEM) through the `nextssl` crate: a child of `ops`. Not in
//! the per-algorithm modules (feature `one-table`, tools/wasm_algos.py), which build without `nextssl`.

use super::*;

/// `which`: 0 = public key, 1 = private key.
const KEY_PUBLIC: u32 = 0;
const KEY_PRIVATE: u32 = 1;

fn key_format(format: u32) -> E<nextssl::KeyFormat> {
    match format {
        0 => Ok(nextssl::KeyFormat::Der),
        1 => Ok(nextssl::KeyFormat::Pem),
        _ => Err(Error::InvalidInput("format must be 0 (DER) or 1 (PEM)")),
    }
}

/// Raw key (NextSSL form) to its standard container.
pub fn key_export(policy: Policy, alg: &str, which: u32, key: &[u8], format: u32) -> R {
    chk(key)?;
    let f = key_format(format)?;
    match which {
        KEY_PUBLIC => one(nextssl::keyfmt::export_public_in(
            policy,
            alg,
            &pubkey(key)?,
            f,
        )?),
        KEY_PRIVATE => Ok(vec![nextssl::keyfmt::export_private_in(
            policy,
            alg,
            &privkey(key)?,
            f,
        )?]),
        _ => Err(Error::InvalidInput("which must be 0 (public) or 1 (private)").into()),
    }
}

/// Standard container (DER or PEM) to `[algorithm id, raw key]`.
pub fn key_import(policy: Policy, which: u32, data: &[u8]) -> R {
    chk(data)?;
    let (id, key) = match which {
        KEY_PUBLIC => {
            let (id, pk) = nextssl::keyfmt::import_public_in(policy, data)?;
            (id, pk.as_bytes().to_vec())
        }
        KEY_PRIVATE => {
            let (id, sk) = nextssl::keyfmt::import_private_in(policy, data)?;
            (id, sk.as_bytes().to_vec())
        }
        _ => return Err(Error::InvalidInput("which must be 0 (public) or 1 (private)").into()),
    };
    Ok(vec![z(id.as_bytes().to_vec()), z(key)])
}
