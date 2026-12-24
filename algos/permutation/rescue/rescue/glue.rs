//! Adapter: Rescue permutation (Marvellous design) over the BN254 scalar field, t = 3, x^5, 16 double rounds -> nextssl `BlockCipher` with an empty key. Source in algo.toml.

use nextssl_core::{
    BlockCipher, Error, KeyedBlockCipher, Len, Params, Result, Sizes, SymmetricKey,
};

const BLOCK: usize = 96;

use num_bigint::BigUint;

/// The BN254 scalar field.
const P: &str = "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001";

fn n(h: &str) -> BigUint {
    BigUint::parse_bytes(h.as_bytes(), 16).unwrap_or_default()
}

/// The state: big-endian 32-byte field elements, each below the modulus.
fn load(b: &[u8], p: &BigUint) -> Result<Vec<BigUint>> {
    let s: Vec<_> = b.chunks_exact(32).map(BigUint::from_bytes_be).collect();
    if s.iter().any(|x| x >= p) {
        return Err(Error::InvalidInput(
            "a field element is not below the modulus",
        ));
    }
    Ok(s)
}

fn store(s: &[BigUint], b: &mut [u8]) {
    for (o, x) in b.chunks_exact_mut(32).zip(s) {
        let x = x.to_bytes_be();
        o.fill(0);
        o[32 - x.len()..].copy_from_slice(&x);
    }
}

const T: usize = 3;

const MDS: [[&str; 3]; 3] = [
    ["7d", "f23", "1898e"],
    [
        "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593efffff66",
        "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593efffedb9",
        "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593effe2722",
    ],
    ["1f", "326", "4f52"],
];

const RC: [[&str; 3]; 33] = [
    [
        "76cafb06e64e9d500015d06331f0dd8831c007720c2288aab241c89ddbd00d6",
        "2e4960d685e5ed81666b3dfcfbcaabb1a2f29a86b44a008fc949638379003c12",
        "2b7b90c90534ab78aaf288d7e1a4764eda3b985cb9c8b3ecfc4c3326f060ed0e",
    ],
    [
        "6f434dccc3b79d848255593ddc457f1ea07924ea8fb7e2bba3f135f8584e061",
        "1c2520c0b0eb5c5b4239d5f1154e91a10735d90149f3470b113a960a607c62f7",
        "1785c42d148074bfe468ead2cabe040a4d2b6a54f670c146801f1c25eac98720",
    ],
    [
        "652877c435a962b5286c58833f35e3bcfc2335f741be7aa73d5f66d1d9214c9",
        "22254d6f991d779435e99b28f063434d8bcfd9df46c4a67358e050e04d67a4fb",
        "2de867780f93ea70552aeaf949692c23936c426fc3e46c2c8addc84f9a279ca",
    ],
    [
        "243dc94d534dcccad48984119ffd0d0351e5046ee5994a63ebeb67c8b1b2be82",
        "b4d20b1be885e05e64ee6cfa967b61a2dee7315153633d28fd4e05a7ccc82ca",
        "173db391b0453aed53d8394b8afbda1d2b63e7747f195f022c3afb5acb25834b",
    ],
    [
        "b936273e36c9ffae3575622c21f9a8e954de324c01a36280b5304addcef2f71",
        "2dd8a0dedf3b090d4257a04fc19f6a7d46d13a01093b0ebb9b27a385a62d57e6",
        "1c6705409cd2609608d641f34aac9f36aa1d76ce9b66a3c11aeab6a47739f38a",
    ],
    [
        "19ccb119bda072deca643509e48d2328b154700b960936b555176d3d9dc175c4",
        "4d132c0580f2a845447b70d50f30b0e5d635de4afd0b9b8362c07403227b701",
        "284191d0815d79b937f7596ad2c7fa49c15533a35ef7d6cb462ab333a77a5db6",
    ],
    [
        "dd4188fef392a37cfa31cec62b122e78cdaa44058093b293cd7467a52b10c36",
        "8bca7466cfd8e48fd83423949c255e172c1534fd36ff45e7080ef6d4f9bb2a6",
        "2903e7a03a6955dd87d9ae1c720cbe47662f2af0e252e6cf070ed8880b5f6272",
    ],
    [
        "22492960a836ce48e1d2b2a7414455c77d620dbb1eb5c744197542a8debe903d",
        "58e893b900de71bf86656132fabd8c6728171e589e2ec65363065fa57694678",
        "23f356e117c160c69bfb8728351a122d2f71d470c0756e4170146b44fa1ec6b9",
    ],
    [
        "11b3977aa630c271370934be3b558041c2c5f57a334505f0cfc728e45fad4e02",
        "19cd6ecc8b566b267b9935e793bfdcc97c5022fe8cb837dbfff2c3f1fbc47184",
        "201f2daa9ecf1d2696f034a97edd3acc8eb639718f2e304b4b0288d1c3c2e866",
    ],
    [
        "2dd4194708d80dfe9dd599d5ba88a2943dc907745e8d4296de0bd38846b3ffa3",
        "1939c7f913038cb9a3a9c4eed44bb480286bdb1c84bfbc16c69ce026e26933a8",
        "2d66bcae91e2b6f34ebbaf6f1b3f9fbdc71bae54c985d986fb9bbae74b65afe9",
    ],
    [
        "6e529f196f3b16771531b79f0f49501c5a936c0e25ce407252722a2abee4291",
        "15d8196644a08e5e24196a65328ce218ca5fb8912e4e52bd110d887266a9f868",
        "254dbafff8edd9456a395928b4ba6843ea991b610686dbb57481c64f861bd229",
    ],
    [
        "1dc5fdbe0bdff5174429b2eed0d65f74fc09f792468ddffcdbf715231874175d",
        "1b506a28a07f061a6498be6d1ead303a825e8b0a32277663c9c0f17d33ac1caa",
        "4b2bbe555fc76b895c10bf7b9579d6ec39f3cbb4973229b1211aef7fc4ee4e8",
    ],
    [
        "207255c60de945fe49e382c4d1bd94eb86c1da58b18d5d5506b1ba65dd016adc",
        "b1a321e410b3170dc4e466672cac5adf6e80e86c8842c4dbdf44d756411026a",
        "b01c394d42ff8b33e34de2834a0b4cbf95eba8770e807587d6a7e6cf2a16ec0",
    ],
    [
        "297ffa75a4e4324fa97df3d258576bcd8b914d0a13c97b64b7d80bc90a43f449",
        "2833547124618ccab2281da040653aeb7584290432ab8a6759e553326e691587",
        "12d861936aeede14a0e86fb32ab9285e5ae0b9af6182b60213b3bd93b18a56e1",
    ],
    [
        "5f5af8f2f24cd3ca750cb5e7c434e7898dacf159d796b4392baea9093751e80",
        "bb61faed20b33014f015f907d840b2a2900ae2ff2cfba751a5fbaae64dd8808",
        "1ac95223ea194bb57518ffc4f603bfaee7288eaa7db5571f831c87657824ecef",
    ],
    [
        "d3d9b53057d01ad31792230bd2effb8d29bf87d5410db472cd0bda10478c71f",
        "5c3efb779217e533ca98fe1af1d74f6fbb7e9e272f79ee0a64226a442805ef9",
        "a290c8e8ca26ba4a18f6319f7b3f15b9e17ceffd50022a247820182e7d812e7",
    ],
    [
        "eaad3876eb7850e48f24946b38407fb87fd83525ab616803028f74680ba9ae2",
        "9b5887776ef9d818d6ed741216e0de36e399ccb90128c7e29f1b8a2f49f66a7",
        "1c77f68518a15db94359e65d1b8aa8dc178e732759f1c143308d1479c69410b4",
    ],
    [
        "27c6c0b65cbcfe30722abdaa914e373f451938d64387fe8e339e22a086dc2ad0",
        "eefaf770f55437bd202c0e8d9bc34542325509f46f2e4d11eabdc877ca54b5",
        "1b1bdaec192207cf4f872be780665dd2b61ea16a32625318a176d169edfcac03",
    ],
    [
        "179c54a5ee95a6cb75e02c1064e78f5a3a039365890b785fb0e404f11bc408e4",
        "2d7e786c28bd18089eceef9e4cbf3b3e35c7302e0f5743173a96c3c1a48fc635",
        "2d62347d07d2c842125e20d4f99309f58bd10745c9dd7107d1f4327aef1bcb92",
    ],
    [
        "19509854d7dca204467fc819aa1fa746e9a5a05495e48dc3ca1c0e8dcf320fc6",
        "224c04a9f562100fc7ed41225c6a015be16cc6760115f86c9c56fd33d165fbc3",
        "1c6ee30eba73a51d4c7315a5d957a224467e5e8e64c10d252e0cc4e2dd1430a5",
    ],
    [
        "1d429a3d0e9906844409e8a800f667931067a0ef75d2ba0e881c8f59dfa341d9",
        "219955d1602b9aa5631d8742475f43c854174c85e23b4f5fc78658909673fc6d",
        "2bab7e8899dbf423aec2d811d8203614e33c4f78b4a505fec7482957871c2cfc",
    ],
    [
        "1d24f2221e734161bdec03798a59f92fe011e2b5eb64eeeb6019fad69d9ac977",
        "2957138bb1b094685c79d5d46de43db839a9cb63442da3020f1eee0a4f8c593",
        "176512125a4f7eb4854778177e3b9628bce4cbf4922dc5b53d1c54deaf05fc25",
    ],
    [
        "1e5447383836c8975849baeba827c692ecf2bbc5ae1c4b8900118f2d22ba8fc3",
        "2b864b6ec8adf667c7b5f4fcd0ba01cdc0e2256495d2c88005d2c05d6b7b1139",
        "1f2705db2b018f8f9fa2b4f63ebd425d902f42ea89d9a139680ef30f9a40c2a0",
    ],
    [
        "22411cb367bf8d6b85cc940716101dbab34b5a3675bc14964440acdf6f4728ee",
        "5efd2db84a2829d2b858c4a5fc605cd172668b88ccf4161e1e74d1f99bb87f7",
        "2a73cc0cd05756735f5c4a7c2db393cd763ff0422f092dbea920f35800a0443d",
    ],
    [
        "23c9325ceabee9421d8c0d67507684d2da32536a434a71b9521da4758191287c",
        "c2de562d75f443d5178c46b3587a0e819999c34596d066cb7f2ae43297ecd36",
        "10f2c886fe7c662273ea04c61bd9a55a27dd3124b90fdc11bbc42d69faf02515",
    ],
    [
        "64e6315556732f3e59c4daf6811251c91571d13c031252e6ee0a0f156358080",
        "d6c0c5f0a642a2baf9661aa9c92c36add12a7d1cc07092389681d785ee5a1b",
        "1b8e9b85b2276e2310cf43009b395841a4e7443b02fc11e3805c8057af9ec016",
    ],
    [
        "134d1db12e154196562f98352924727d6a15af32b014b1f30517280038a69b0d",
        "1f4929a0318c399d5da704418d8927e065a1909b710ae8246e3907bdf671e2ee",
        "2284357dda098f5959341918fd0d869300f5b4402c68ccf382806048ed43b41a",
    ],
    [
        "2a5fe3e470ac2d5cc16c6ba1a2d640d08bb9ad0d5bed7a92e4af7428a08e6009",
        "109a8402ddcfe6d0d9def17be6e3f57134c9322ea8b51bc2eba48478500c45a0",
        "25db7285727a33d609354160d1eaff235edee1f424e690fd07380145293155a4",
    ],
    [
        "2aa1fbf4dda18f26b64784f8af72298c2a0d9d749508d50f0de18da89f90e849",
        "14c00e316fe46f91b927fa5bfee0abffe50a4656fbdb8ab0406e12b9c6cedc75",
        "71afd0d51bdf80ce994a978488ebc67c42056372df2574818c2e3fbbc38a59f",
    ],
    [
        "1979fc1edc9d79f5ef9c4f4460ad77e3f2f797657f4fd04c60e2b4cd62831392",
        "20073546ff0b3b26f828dd4e32d87ba8c4e2153d6dc89c1bd456ef191b2e1490",
        "2c5e08f83ac10d40333f82a2c1e6bb1b7036ee08a02647b91c63af24eea067a3",
    ],
    [
        "2581f014b159f144ea625ca4247a5da44a63a07e44ea19d128ce907b13e6bc61",
        "148e61eb42812399018f77200ebaaa09cbe69f32e6d2a52d9ccf4b3c006e5520",
        "1a5ca5b973e32a3d0dfbc2084b479d57c9be59dd04ac967b7b22bde9337af8fe",
    ],
    [
        "9085f75aeb0518c53316a1e0f599b700e48246be6616d519fae169fed039184",
        "2966293cbf74dd860b9ee3b997c5558c87a2dd9d2d542fe65d9bfc8e6b7b8119",
        "2d61e729b1e90d26436b40c9cd1417613da9021407f459e7d0d158003cb41028",
    ],
    [
        "1545e853e0dcd9c0a53d032279c7df2f177d065f821fad423c7986e5b0d1b615",
        "bcfe2a67eb781ee66fec30f16655292f1452d4728f173fcda10c4e9bf0be369",
        "23dd8a234a86db86411ad063b59ba9a57a495054c79aae60ffdb8c287638c99a",
    ],
];

/// 1/5 modulo p - 1.
const D_INV: &str = "26b6a528b427b35493736af8679aad17535cb9d394945a0dcfe7f7a98ccccccd";

fn pow5(x: &BigUint, p: &BigUint) -> BigUint {
    let y = x * x % p;
    &y * &y % p * x % p
}

fn add_rc(s: &mut [BigUint], rc: &[&str], p: &BigUint) {
    for (x, c) in s.iter_mut().zip(rc) {
        *x = (&*x + n(c)) % p;
    }
}

/// Matrix times state.
fn matmul(m: &[[&str; T]; T], s: &[BigUint], p: &BigUint) -> Vec<BigUint> {
    m.iter()
        .map(|r| {
            r.iter()
                .zip(s)
                .fold(BigUint::default(), |a, (c, x)| a + n(c) * x)
                % p
        })
        .collect()
}

fn permute(b: &mut [u8]) -> Result<()> {
    let p = n(P);
    let mut s = load(b, &p)?;
    add_rc(&mut s, &RC[0], &p);
    for (r, rc) in RC[1..].iter().enumerate() {
        for x in &mut s {
            *x = if r % 2 == 0 {
                x.modpow(&n(D_INV), &p)
            } else {
                pow5(x, &p)
            };
        }
        s = matmul(&MDS, &s, &p);
        add_rc(&mut s, rc, &p);
    }
    store(&s, b);
    Ok(())
}

#[derive(Clone, Copy)]
struct Perm;

impl KeyedBlockCipher for Perm {
    fn block_len(&self) -> usize {
        BLOCK
    }

    fn encrypt_block(&self, block: &mut [u8]) -> Result<()> {
        Len::fixed(BLOCK).check("block", block.len())?;
        permute(block)
    }

    fn decrypt_block(&self, _block: &mut [u8]) -> Result<()> {
        Err(Error::Unsupported)
    }
}

impl BlockCipher for Perm {
    fn sizes(&self) -> Sizes {
        Sizes {
            key: Some(Len::fixed(0)),
            block: Some(Len::fixed(BLOCK)),
            ..Sizes::NONE
        }
    }

    fn keyed(&self, key: &SymmetricKey) -> Result<Box<dyn KeyedBlockCipher>> {
        Len::fixed(0).check("key", key.len())?;
        Ok(Box::new(*self))
    }
}

/// Registry constructor.
pub fn new(_params: &Params) -> Result<Box<dyn BlockCipher>> {
    Ok(Box::new(Perm))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn kat_json() {
        let doc: serde_json::Value = serde_json::from_str(include_str!("kat/kat.json")).unwrap();
        let k = SymmetricKey::from_bytes(&[], Len::fixed(0)).unwrap();
        for v in doc["vectors"].as_array().unwrap() {
            let f = |n: &str| unhex(v[n].as_str().unwrap());
            let mut b = f("pt_hex");
            BlockCipher::encrypt_block(&Perm, &k, &mut b).unwrap();
            assert_eq!(b, f("ct_hex"), "{}", v["id"]);
            assert!(BlockCipher::decrypt_block(&Perm, &k, &mut b).is_err());
        }
        assert!(BlockCipher::encrypt_block(&Perm, &k, &mut [0; BLOCK - 1]).is_err());
    }
}
