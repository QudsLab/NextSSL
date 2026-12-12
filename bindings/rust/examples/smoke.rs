//! Smoke test: cargo run --example smoke
use nextssl::{Arg, Error, NextSsl};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() -> Result<(), Error> {
    let n = NextSsl::load()?;
    assert_eq!(
        hex(&n.hash("sha3-256", b"abc")?),
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    );
    let alg = Arg::from("ml-kem-768");
    let keys = n.call("kem_keygen", &[alg, Arg::Null])?;
    let enc = n.call("kem_encaps", &[alg, Arg::Null, keys[0].bytes().into()])?;
    let dec = n.call(
        "kem_decaps",
        &[alg, Arg::Null, keys[1].bytes().into(), enc[0].bytes().into()],
    )?;
    assert!(enc[1] == dec[0] && dec[0].bytes().len() == 32);
    let x = n.call("xof", &["shake256".into(), Arg::Null, Arg::Bytes(b""), Arg::Int(5000)])?;
    assert!(x[0].bytes().len() == 5000 && hex(x[0].bytes()).starts_with("46b9dd2b0ba88d13233b3feb743eeb24"));
    assert!(matches!(n.hash("no-such-algorithm", b""), Err(Error::Code(..))));
    assert!(matches!(n.hash("sha3-256\0x", b""), Err(Error::Argument(_))));
    assert!(matches!(n.call("hash_with", &[Arg::Null]), Err(Error::Argument(_))));
    let count = n.algorithms_json(None)?.matches("\"id\"").count();
    let pk = keys[0].bytes().len();
    println!("rust ok: {} {pk} {count} algorithms", NextSsl::version());
    Ok(())
}
