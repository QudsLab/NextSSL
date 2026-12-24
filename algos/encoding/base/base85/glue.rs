//! Adapter: `base85` crate (RFC 1924 Base85) -> nextssl `Encoding`.
//!
//! Strict on decode: the text must be valid RFC 1924 alphabet and must re-encode to exactly the
//! input (rejects any non-canonical trailing group). Input is limited to nextssl_core::MAX_INPUT_LEN.

use nextssl_core::{Encoding, Error, Params, Result};

struct Impl;

/// The RFC 1924 alphabet in digit order.
const ALPHABET: &[u8; 85] =
    b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~";

/// Whether every group of five digits fits 32 bits. The upstream computes that value in `u32` unchecked, which panics
/// in builds with overflow checks. Its padding of a short last group (digit value 126) is counted in. Characters
/// outside the alphabet are left to the upstream, which reports them.
fn groups_fit(text: &[u8]) -> bool {
    text.chunks(5).all(|group| {
        let value = (0..5).fold(0u64, |v, i| {
            let digit = group.get(i).map_or(126, |c| {
                ALPHABET.iter().position(|a| a == c).unwrap_or(0) as u64
            });
            v * 85 + digit
        });
        value <= u64::from(u32::MAX)
    })
}

impl Encoding for Impl {
    fn encode(&self, data: &[u8]) -> Result<Vec<u8>> {
        nextssl_core::check_len("data", data.len(), 0, nextssl_core::MAX_INPUT_LEN)?;
        Ok(base85::encode(data).into_bytes())
    }

    fn decode(&self, text: &[u8]) -> Result<Vec<u8>> {
        nextssl_core::check_len("text", text.len(), 0, nextssl_core::MAX_INPUT_LEN)?;
        let s = std::str::from_utf8(text).map_err(|_| Error::InvalidInput("invalid base85"))?;
        if !groups_fit(text) {
            return Err(Error::InvalidInput("invalid base85"));
        }
        let data = base85::decode(s).map_err(|_| Error::InvalidInput("invalid base85"))?;
        if base85::encode(&data).as_bytes() != text {
            return Err(Error::InvalidInput("non-canonical base85"));
        }
        Ok(data)
    }
}

/// Registry constructor. base85 takes no parameters.
pub fn new(_params: &Params) -> Result<Box<dyn Encoding>> {
    Ok(Box::new(Impl))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_above_32_bits_are_errors() {
        // every length of the largest value round-trips; one above it, or a short group near it, is refused
        for n in 0..=8 {
            let data = vec![0xff; n];
            let text = Impl.encode(&data).unwrap();
            assert_eq!(Impl.decode(&text).unwrap(), data);
        }
        assert_eq!(Impl.encode(&[0xff; 4]).unwrap(), b"|NsC0");
        for bad in [
            &b"|NsC1"[..],
            b"~~~~~",
            b"~",
            b"~~",
            b"~~~",
            b"~~~~",
            b"00000~~~~~",
        ] {
            assert!(Impl.decode(bad).is_err(), "{bad:?}");
        }
    }
}
