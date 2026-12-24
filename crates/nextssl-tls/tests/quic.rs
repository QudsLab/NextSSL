//! QUIC packet protection against the sample packets of RFC 9001 appendix A (A.2 client Initial, A.3 server
//! Initial, A.5 ChaCha20-Poly1305 short header; the hex below is copied from the RFC text), and a QUIC handshake of
//! every CommonSSL group.

#![cfg(feature = "quic")]

use std::sync::Arc;

use nextssl_tls::rustls::crypto::cipher::{AeadKey, Iv};
use nextssl_tls::rustls::pki_types::pem::PemObject;
use nextssl_tls::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use nextssl_tls::rustls::quic::{self, KeyChange, Keys, Space, Version};
use nextssl_tls::rustls::{
    ClientConfig, RootCertStore, ServerConfig, Side, SupportedCipherSuite, Tls13CipherSuite,
};
use nextssl_tls::{provider, Profile};

const DCID: &str = "8394c8f03e515708";
/// A.2: the CRYPTO frame, before padding to 1162 bytes.
const CLIENT_FRAMES: &str = "060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e86804fe3a47f06a2b69484c000004130113\
     02010000c000000010000e00000b6578616d706c652e636f6dff01000100000a00080006001d00170018001000070005\
     04616c706e000500050100000000003300260024001d00209370b2c9caa47fbabaf4559fedba753de171fa71f50f1ce1\
     5d43e994ec74d748002b0003020304000d0010000e0403050306030203080408050806002d00020101001c0002400100\
     3900320408ffffffffffffffff05048000ffff07048000ffff0801100104800075300901100f088394c8f03e51570806\
     048000ffff";
const CLIENT_PACKET: &str = "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11d242b123dc9bd8bab936b47d92ec356c\
     0bab7df5976d27cd449f63300099f3991c260ec4c60d17b31f8429157bb35a1282a643a8d2262cad67500cadb8e7378c\
     8eb7539ec4d4905fed1bee1fc8aafba17c750e2c7ace01e6005f80fcb7df621230c83711b39343fa028cea7f7fb5ff89\
     eac2308249a02252155e2347b63d58c5457afd84d05dfffdb20392844ae812154682e9cf012f9021a6f0be17ddd0c208\
     4dce25ff9b06cde535d0f920a2db1bf362c23e596d11a4f5a6cf3948838a3aec4e15daf8500a6ef69ec4e3feb6b1d98e\
     610ac8b7ec3faf6ad760b7bad1db4ba3485e8a94dc250ae3fdb41ed15fb6a8e5eba0fc3dd60bc8e30c5c4287e53805db\
     059ae0648db2f64264ed5e39be2e20d82df566da8dd5998ccabdae053060ae6c7b4378e846d29f37ed7b4ea9ec5d82e7\
     961b7f25a9323851f681d582363aa5f89937f5a67258bf63ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556\
     be52afe3f565636ad1b17d508b73d8743eeb524be22b3dcbc2c7468d54119c7468449a13d8e3b95811a198f3491de3e7\
     fe942b330407abf82a4ed7c1b311663ac69890f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00\
     f064c99e3dd97911d39fe9c5d0b23a229a234cb36186c4819e8b9c5927726632291d6a418211cc2962e20fe47feb3edf\
     330f2c603a9d48c0fcb5699dbfe5896425c5bac4aee82e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2c25e50fd\
     14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c1f28ff18f58891ffef132eef2fa09346aee33c28eb130ff2\
     8f5b766953334113211996d20011a198e3fc433f9f2541010ae17c1bf202580f6047472fb36857fe843b19f5984009dd\
     c324044e847a4f4a0ab34f719595de37252d6235365e9b84392b061085349d73203a4a13e96f5432ec0fd4a1ee65accd\
     d5e3904df54c1da510b0ff20dcc0c77fcb2c0e0eb605cb0504db87632cf3d8b4dae6e705769d1de354270123cb11450e\
     fc60ac47683d7b8d0f811365565fd98c4c8eb936bcab8d069fc33bd801b03adea2e1fbc5aa463d08ca19896d2bf59a07\
     1b851e6c239052172f296bfb5e72404790a2181014f3b94a4e97d117b438130368cc39dbb2d198065ae3986547926cd2\
     162f40a29f0c3c8745c0f50fba3852e566d44575c29d39a03f0cda721984b6f440591f355e12d439ff150aab7613499d\
     bd49adabc8676eef023b15b65bfc5ca06948109f23f350db82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e\
     8f2e6ff5800175f113253d8fa9ca8885c2f552e657dc603f252e1a8e308f76f0be79e2fb8f5d5fbbe2e30ecadd220723\
     c8c0aea8078cdfcb3868263ff8f0940054da48781893a7e49ad5aff4af300cd804a6b6279ab3ff3afb64491c85194aab\
     760d58a606654f9f4400e8b38591356fbf6425aca26dc85244259ff2b19c41b9f96f3ca9ec1dde434da7d2d392b905dd\
     f3d1f9af93d1af5950bd493f5aa731b4056df31bd267b6b90a079831aaf579be0a39013137aac6d404f518cfd4684064\
     7e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241e221af44860018ab0856972e194cd934";
const SERVER_FRAMES: &str = "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf73988cfc79825df566dc5430b9a045a1200\
     130100002e00330024001d00209d3c940d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00\
     020304";
const SERVER_PACKET: &str = "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a5816b6394100f37a1c69797554780bb3\
     8cc5a99f5ede4cf73c3ec2493a1839b3dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84\
     022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc42158407dd074ee";

fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn initial(side: Side) -> Keys {
    nextssl_tls::quic::initial_suite().keys(&unhex(DCID), side, Version::V1)
}

/// Protects, compares with the RFC packet, then lets the other side remove the protection again.
fn check(side: Side, header: &str, pn: u64, pn_len: usize, frames: &[u8], packet: &str) {
    let keys = initial(side);
    let mut hdr = unhex(header);
    let mut body = frames.to_vec();
    let tag = keys
        .local
        .packet
        .encrypt_in_place(pn, &hdr, &mut body)
        .unwrap();
    body.extend_from_slice(tag.as_ref());
    let pn_at = hdr.len() - pn_len;
    let from = 4 - pn_len;
    let (first, rest) = hdr.split_at_mut(1);
    keys.local
        .header
        .encrypt_in_place(
            &body[from..from + 16],
            &mut first[0],
            &mut rest[pn_at - 1..],
        )
        .unwrap();
    assert_eq!([&hdr[..], &body[..]].concat(), unhex(packet));

    let peer = initial(match side {
        Side::Client => Side::Server,
        Side::Server => Side::Client,
    });
    let (first, rest) = hdr.split_at_mut(1);
    peer.remote
        .header
        .decrypt_in_place(
            &body[from..from + 16],
            &mut first[0],
            &mut rest[pn_at - 1..],
        )
        .unwrap();
    assert_eq!(hdr, unhex(header));
    let mut bad = body.clone();
    bad[7] ^= 1;
    assert!(peer
        .remote
        .packet
        .decrypt_in_place(pn, &hdr, &mut bad)
        .is_err());
    let plain = peer
        .remote
        .packet
        .decrypt_in_place(pn, &hdr, &mut body)
        .unwrap();
    assert_eq!(plain, frames);
}

#[test]
fn rfc9001_a2_client_initial() {
    let mut frames = unhex(CLIENT_FRAMES);
    frames.resize(1162, 0);
    let header = "c300000001088394c8f03e5157080000449e00000002";
    check(Side::Client, header, 2, 4, &frames, CLIENT_PACKET);
}

#[test]
fn rfc9001_a3_server_initial() {
    let header = "c1000000010008f067a5502a4262b50040750001";
    check(
        Side::Server,
        header,
        1,
        2,
        &unhex(SERVER_FRAMES),
        SERVER_PACKET,
    );
}

fn chacha() -> &'static Tls13CipherSuite {
    provider(Profile::CommonSsl)
        .cipher_suites
        .iter()
        .find_map(|s| match s {
            SupportedCipherSuite::Tls13(t)
                if format!("{:?}", t.common.suite).contains("CHACHA20") =>
            {
                Some(*t)
            }
            _ => None,
        })
        .unwrap()
}

#[test]
fn rfc9001_a5_chacha20_short_header() {
    let alg = chacha().quic.unwrap();
    let key = |h: &str| AeadKey::from(<[u8; 32]>::try_from(unhex(h)).unwrap());
    let iv = Iv::from(<[u8; 12]>::try_from(unhex("e0459b3474bdd0e44a41c144")).unwrap());
    let pk = alg.packet_key(
        key("c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8"),
        iv,
    );
    let hp = alg.header_protection_key(key(
        "25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4",
    ));
    let mut hdr = unhex("4200bff4");
    let mut body = vec![0x01];
    let tag = pk.encrypt_in_place(654360564, &hdr, &mut body).unwrap();
    body.extend_from_slice(tag.as_ref());
    let (first, pn) = hdr.split_at_mut(1);
    hp.encrypt_in_place(&body[1..17], &mut first[0], pn)
        .unwrap();
    assert_eq!(
        [&hdr[..], &body[..]].concat(),
        unhex("4cfe4189655e5cd55c41f69080575d7999c25a5bfb")
    );
}

#[test]
fn wrong_sample_length_is_refused() {
    let keys = initial(Side::Client);
    let (mut first, mut pn) = (0xc3u8, [0u8; 4]);
    assert!(keys
        .local
        .header
        .encrypt_in_place(&[0; 15], &mut first, &mut pn)
        .is_err());
    assert_eq!((first, pn), (0xc3, [0; 4]));
}

fn data(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(name)
}

#[test]
fn quic_handshake_every_group() {
    for group in provider(Profile::CommonSsl)
        .kx_groups
        .iter()
        .map(|g| g.name())
    {
        let mut p = nextssl_tls::quic::provider(Profile::CommonSsl);
        p.kx_groups.retain(|g| g.name() == group);
        let p = Arc::new(p);
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_file(data("ca87.pem")).unwrap())
            .unwrap();
        let c = ClientConfig::builder_with_provider(p.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let s = ServerConfig::builder_with_provider(p)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from_pem_file(data("server87.pem")).unwrap()],
                PrivateKeyDer::from_pem_file(data("server87.key")).unwrap(),
            )
            .unwrap();
        let mut c = quic::ClientConnection::new(
            Arc::new(c),
            Version::V1,
            ServerName::try_from("localhost").unwrap(),
            b"client params".to_vec(),
        )
        .unwrap();
        let mut s =
            quic::ServerConnection::new(Arc::new(s), Version::V1, b"server params".to_vec())
                .unwrap();
        let (mut ck, mut sk) = (None, None);
        // The packet number space each side writes in: it moves on with every key change.
        let (mut cs, mut ss) = (Space::Initial, Space::Initial);
        for _ in 0..10 {
            loop {
                let (mut buf, from) = (Vec::new(), cs);
                let change = c.write_hs(&mut buf);
                s.read_hs_in_space(&buf, from).unwrap();
                match change {
                    Some(KeyChange::Handshake { .. }) => cs = Space::Handshake,
                    Some(KeyChange::OneRtt { keys, .. }) => {
                        cs = Space::ApplicationData;
                        ck = Some(keys);
                    }
                    None => break,
                }
            }
            loop {
                let (mut buf, from) = (Vec::new(), ss);
                let change = s.write_hs(&mut buf);
                c.read_hs_in_space(&buf, from).unwrap();
                match change {
                    Some(KeyChange::Handshake { .. }) => ss = Space::Handshake,
                    Some(KeyChange::OneRtt { keys, .. }) => {
                        ss = Space::ApplicationData;
                        sk = Some(keys);
                    }
                    None => break,
                }
            }
        }
        assert!(!c.is_handshaking() && !s.is_handshaking(), "{group:?}");
        // The Initial suite is only the last choice; the profile's own first suite is negotiated.
        assert_eq!(
            c.negotiated_cipher_suite().unwrap().suite(),
            provider(Profile::CommonSsl).cipher_suites[0].suite()
        );
        assert_eq!(c.quic_transport_parameters(), Some(&b"server params"[..]));
        let (ck, sk) = (ck.unwrap(), sk.unwrap());
        let mut msg = b"one rtt data".to_vec();
        let tag = ck.local.packet.encrypt_in_place(9, b"h", &mut msg).unwrap();
        msg.extend_from_slice(tag.as_ref());
        let plain = sk
            .remote
            .packet
            .decrypt_in_place(9, b"h", &mut msg)
            .unwrap();
        assert_eq!(plain, b"one rtt data", "{group:?}");
    }
}
