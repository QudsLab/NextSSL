//! Adapter: `slip39-core` 0.1.5 (SLIP-0039, Shamir secret sharing for mnemonic codes) -> nextssl `Threshold`.
//! A share is the SLIP-0039 mnemonic as UTF-8 text. `split` makes one group of `t`-of-`n`; `combine` accepts every set the
//! standard defines (several groups included) and gives back the master secret, decrypted with the passphrase given at
//! construction (`passphrase`, printable ASCII, default empty; the official vectors use "TREZOR"). A wrong passphrase gives a
//! different secret, not an error: that is what the standard defines.
//! Limits: 1 <= t <= n <= 16, t = 1 only with n = 1 (SLIP-0039 rule), secret 16..=64 bytes and even. Shares carry the PBKDF2
//! iteration exponent, so `combine` refuses a set above `max_iteration_exponent` before any key derivation runs (a share set
//! from an untrusted source could otherwise demand minutes of work). Duplicate shares are an error here (the crate would drop
//! them silently). All randomness comes from the caller's EntropySource; there is no OS fallback (getrandom is off).

use nextssl_core::{EntropySource, Error, Len, Params, Result, Share, Threshold, Zeroizing};
use slip39_core::{EncryptedSecret, GroupSpec, RandomSource, Share as UpShare};

const MAX_N: usize = 16;
const SECRET_MIN: usize = 16;
const SECRET_MAX: usize = 64;
/// A mnemonic is words of at most 8 letters plus separators; 1024 bytes is far above the 33-word maximum.
const SHARE: Len = Len::range(1, 1024);
/// A set with every group and every member: at most 16 groups of 16.
const MAX_SET: usize = 256;
const PASSPHRASE_MAX: usize = 255;

/// Bridges nextssl's `EntropySource` to the crate's `RandomSource`; a failing source is an error, zeros are never used.
struct Rng<'a>(&'a mut dyn EntropySource);
impl RandomSource for Rng<'_> {
    fn fill(&mut self, buf: &mut [u8]) -> core::result::Result<(), slip39_core::Error> {
        self.0.fill(buf).map_err(|_| slip39_core::Error::Random)
    }
}

fn map_err(e: slip39_core::Error) -> Error {
    use slip39_core::Error as E;
    match e {
        E::Random => Error::EntropyFailure("entropy source failed"),
        E::InvalidWord { .. } => Error::InvalidInput("slip39: word not in the word list"),
        E::TooFewWords | E::InvalidLength => Error::InvalidInput("slip39: invalid mnemonic length"),
        E::Checksum => Error::InvalidInput("slip39: invalid checksum"),
        E::Padding => Error::InvalidInput("slip39: invalid padding"),
        E::InvalidHeader => Error::InvalidInput("slip39: share header out of range"),
        E::GroupThresholdExceedsCount | E::InvalidGroups | E::InvalidGroup { .. } => {
            Error::InvalidInput("slip39: invalid group threshold or count")
        }
        E::InvalidValueLength | E::ValueLengthMismatch | E::InvalidSecretLength => {
            Error::InvalidInput("slip39: invalid share or secret value length")
        }
        E::Empty => Error::InvalidInput("slip39: no shares"),
        E::SetMismatch => Error::InvalidInput("slip39: shares are from different sets"),
        E::WrongGroupCount { .. } => Error::InvalidInput("slip39: wrong number of groups"),
        E::WrongMemberCount { .. } => {
            Error::InvalidInput("slip39: wrong number of shares in a group")
        }
        E::MemberThresholdMismatch { .. } => {
            Error::InvalidInput("slip39: member thresholds differ")
        }
        E::DuplicateIndex => Error::InvalidInput("slip39: duplicate member index"),
        E::Digest => Error::InvalidInput("slip39: digest mismatch (a share is wrong or corrupted)"),
        E::InvalidPassphrase => Error::InvalidInput("slip39: passphrase is not printable ASCII"),
        E::InvalidExponent => Error::InvalidInput("slip39: iteration exponent above 15"),
        _ => Error::Backend("slip39: unknown error"),
    }
}

struct Alg {
    passphrase: Zeroizing<Vec<u8>>,
    iteration_exponent: u8,
    max_iteration_exponent: u8,
}

impl Threshold for Alg {
    fn max_parties(&self) -> usize {
        MAX_N
    }

    fn split(
        &self,
        secret: &[u8],
        t: usize,
        n: usize,
        rng: &mut dyn EntropySource,
    ) -> Result<Vec<Share>> {
        nextssl_core::check_threshold(t, n, MAX_N)?;
        if t == 1 && n > 1 {
            return Err(Error::InvalidInput(
                "slip39: threshold 1 is only allowed with a single share",
            ));
        }
        nextssl_core::check_len("secret", secret.len(), SECRET_MIN, SECRET_MAX)?;
        if secret.len() % 2 != 0 {
            return Err(Error::InvalidInput("slip39: secret length must be even"));
        }
        let mut r = Rng(rng);
        let enc = EncryptedSecret::encrypt(
            secret,
            &self.passphrase,
            true,
            self.iteration_exponent,
            &mut r,
        )
        .map_err(map_err)?;
        // t and n are at most 16 (checked above), so the casts cannot truncate.
        let groups = enc
            .split(1, &[GroupSpec::new(t as u8, n as u8)], &mut r)
            .map_err(map_err)?;
        let members = groups
            .first()
            .ok_or(Error::Backend("slip39: no group produced"))?;
        if members.len() != n {
            return Err(Error::Backend("slip39: wrong number of shares produced"));
        }
        members
            .iter()
            .map(|s| {
                let m = Zeroizing::new(s.to_mnemonic().into_bytes());
                Share::from_bytes(&m, SHARE)
            })
            .collect()
    }

    fn combine(&self, shares: &[Share]) -> Result<Zeroizing<Vec<u8>>> {
        nextssl_core::check_len("shares", shares.len(), 1, MAX_SET)?;
        let mut seen: Vec<&[u8]> = Vec::with_capacity(shares.len());
        let mut parsed: Vec<UpShare> = Vec::with_capacity(shares.len());
        for s in shares {
            SHARE.check("share", s.len())?;
            let b = s.as_bytes();
            if seen.contains(&b) {
                return Err(Error::InvalidInput("slip39: duplicate share"));
            }
            seen.push(b);
            let text = core::str::from_utf8(b)
                .map_err(|_| Error::InvalidInput("slip39: share is not UTF-8"))?;
            parsed.push(UpShare::from_mnemonic(text).map_err(map_err)?);
        }
        let enc = EncryptedSecret::recover(&parsed).map_err(map_err)?;
        if enc.iteration_exponent() > self.max_iteration_exponent {
            return Err(Error::InvalidInput(
                "slip39: iteration exponent above max_iteration_exponent",
            ));
        }
        let mut out = enc.decrypt(&self.passphrase);
        Ok(Zeroizing::new(core::mem::take(&mut *out)))
    }
}

/// Registry constructor. Parameters: `passphrase` (bytes, printable ASCII, default empty), `iteration_exponent` (0..=15,
/// default 1, used by `split`), `max_iteration_exponent` (0..=15, default 6, the largest exponent `combine` accepts).
pub fn new(params: &Params) -> Result<Box<dyn Threshold>> {
    let passphrase = Zeroizing::new(params.opt_bytes("passphrase")?.unwrap_or(&[]).to_vec());
    if passphrase.len() > PASSPHRASE_MAX || !passphrase.iter().all(|b| (0x20..=0x7E).contains(b)) {
        return Err(Error::ParamOutOfRange("passphrase"));
    }
    let get = |name: &'static str, default: u32| -> Result<u8> {
        let v = params.opt_u32(name)?.unwrap_or(default);
        if v > 15 {
            return Err(Error::ParamOutOfRange(name));
        }
        Ok(v as u8)
    };
    Ok(Box::new(Alg {
        passphrase,
        iteration_exponent: get("iteration_exponent", 1)?,
        max_iteration_exponent: get("max_iteration_exponent", 6)?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// splitmix64: deterministic test entropy.
    struct TestRng(u64);
    impl EntropySource for TestRng {
        fn fill(&mut self, dst: &mut [u8]) -> Result<()> {
            for b in dst {
                self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let x = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                let x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                *b = (x ^ (x >> 31)) as u8;
            }
            Ok(())
        }
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    /// Replays kat/kat.json (the 45 official SLIP-0039 vectors): valid sets give the secret, the rest are errors.
    #[test]
    fn reference_vectors() {
        let doc: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let (mut ok, mut bad) = (0, 0);
        for v in doc["vectors"].as_array().unwrap() {
            let id = v["id"].as_str().unwrap();
            let pass = unhex(v["passphrase_hex"].as_str().unwrap());
            let p = Params::new().with("passphrase", nextssl_core::Value::Bytes(pass));
            let alg = new(&p).unwrap();
            let shares: Vec<Share> = v["shares_hex"]
                .as_array()
                .unwrap()
                .iter()
                .map(|h| Share::from_bytes(&unhex(h.as_str().unwrap()), SHARE).unwrap())
                .collect();
            let got = alg.combine(&shares);
            match v.get("secret_hex").and_then(|s| s.as_str()) {
                Some(want) => {
                    assert_eq!(&got.unwrap()[..], &unhex(want)[..], "{id}");
                    ok += 1;
                }
                None => {
                    assert!(got.is_err(), "{id}: invalid set accepted");
                    bad += 1;
                }
            }
        }
        assert_eq!((ok, bad), (15, 30));
    }

    #[test]
    fn round_trip_and_refusals() {
        let alg = new(&Params::new()).unwrap();
        let secret = [0x5Au8; 32];
        let shares = alg.split(&secret, 3, 5, &mut TestRng(7)).unwrap();
        assert_eq!(shares.len(), 5);
        assert_eq!(&alg.combine(&shares[1..4]).unwrap()[..], &secret[..]);
        assert!(alg.combine(&shares[..2]).is_err());
        let again = Share::from_bytes(shares[0].as_bytes(), SHARE).unwrap();
        let dup = [
            again,
            Share::from_bytes(shares[0].as_bytes(), SHARE).unwrap(),
            Share::from_bytes(shares[1].as_bytes(), SHARE).unwrap(),
        ];
        assert!(alg.combine(&dup).is_err());
        assert!(alg.split(&secret, 1, 2, &mut TestRng(1)).is_err());
        assert!(alg.split(&secret[..15], 2, 3, &mut TestRng(1)).is_err());
        assert!(alg.split(&secret, 2, 17, &mut TestRng(1)).is_err());
    }
}
