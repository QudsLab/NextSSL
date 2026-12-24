//! Adapter: Neptune permutation over the BN254 scalar field, t = 4, 6 external and 68 internal rounds -> nextssl `BlockCipher` with an empty key. Source in algo.toml.

use nextssl_core::{
    BlockCipher, Error, KeyedBlockCipher, Len, Params, Result, Sizes, SymmetricKey,
};

const BLOCK: usize = 128;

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

const RC: [[&str; 4]; 74] = [
    [
        "21b0dea3948d3df03d60c8919fa109a38783fd8a0024cf1eba19b8cd5caad20a",
        "1923699e936ab62dbe46885354ed77344e78598c10e75fc82581b356057fb556",
        "27d52e4bf2fc480977dbe4ec1755b680d86e66ccbfb606c932b71b0bb8176bb1",
        "1d59aba2ee7ce339c31e095411d55b5df93b5b39e4e516f3a3472bee8864cf1e",
    ],
    [
        "2872acf6bba5dd288b6178eee5de7cd1df5d0af21fcbfc9dcc851838d68318fa",
        "16fb61359de6fda5eb9daba13fbf2e3f39c47380e03589b27c4a5c396e317680",
        "1040ad28e336ff4cb9dd6855226e4b3d04c4a5028786bdafbe08c011a522fdf0",
        "2609eb01489668f5a5e1c84f3557ffd1464dc6b5aeb4daf05759130af94353f",
    ],
    [
        "1326f71a16d7b6dc655ae06718638f136812f00a93713e2d982fc3ef8c6583b6",
        "1e6195009d17be5d6807de91ab10f9b8ca080a065e32bce3b3e78bcdb98bb23e",
        "9c13285e40a75697aa0c604126663978544a5954cf352f99031766cb1f6337c",
        "2ce706e80121e25b0c10f3b901f7b1f9ba67360469466c145aaa20508a0afb82",
    ],
    [
        "1960433f982246cbb08394b0ba69d215d906dae6b8724f08330b6c3242eadaad",
        "20508605a445ce9bfacac7dc0ca4b8eed5a33c25879bfee02c39689278da3d56",
        "be41eb7abba0340ec27dcdc1a282785c91f5495d266941623823e71b2e5a8da",
        "231d4e8d0056e2f87da88ec3e632931c0dd192a2f08e92f87a5657c4a3961af7",
    ],
    [
        "64d8a1a0777c46bf4dc78217c3095bf29c2f807e89c049a6a37c96614ce128c",
        "1002bf64e5ccdbb947bb81d47350f790b5863edf52db3c94be354dbda779b2f8",
        "819031148c1a753b6ff787c44ba08410752d6ef0568369b20cd10cc62e79185",
        "18e5ea396ec16a5ef83ddcfb31ee3ea65edec9077335894c8a3898fa91003578",
    ],
    [
        "135db0884fc413eb8cae67a9dc060917edcdab3e96a052ade4731e3eae0ae37b",
        "281455f5b08b83ddf12dd41f31c2beec5ab1920d5d9e80d39b6de508fc28cf22",
        "5129125fc22b402fbd10a022d9acd257a0e44db1a954e8e2093a0c59de240ac",
        "2332de9d45f72dc7159f4ffd4da2a8ccec52139eda279810e2b3f1a1959ef185",
    ],
    [
        "24c5937998afb7579aae72824202a04d8b0e8a1124b3e92340e951da018fa976",
        "9399852b2178a63ee9d7c30c0dcc5a353c68e69863879cf1126c4e836466ad5",
        "2b99762da0d09bfc0ade49ab615464b5b2c968678b43f04184c8f8b83d955f7e",
        "1f39f30705800305939622d890af438849081c67360ae380e9f6687e37fa3adb",
    ],
    [
        "1ca10b57fa8785a21aa7b76b3cae715247cfebf8c9b95f4bcb5664ce48a1e9f3",
        "141fc5d5df77a8e9197654658bdea96a9a7035bdcb3556c54b9aea32c4a8edb",
        "163663ab4e86daac03a721cb5c5a99bc7698b7fd9abfe0418277e4c21cd7c246",
        "aa404bd8383edd20c349fec5a71899b1a43a838f5a480111eef04800bc4c0c8",
    ],
    [
        "1c65a4392bd1b3350e5e06f083603aca2ebc75ac176ff08898c1d6e7bd381303",
        "10481b59059457e92ff25a7e3d22bbd477cf52ca4f937c81ffea3f9ace4b8bec",
        "105b163a57c76218ed7d0e0e0c4b6770168c48e7b55da681cbd8050e160c057a",
        "dcb878ce73a359114f88ee0b513ee6fec98a584eccf9161461c1d66b03b818e",
    ],
    [
        "d6aaf353d2b4c9ad1a1cbeb344033da04e7c11d0b201302f763e88b34757778",
        "1f050a6a853adbd40073bd288b3e988610164a1489293b087e053472f6ef47e6",
        "463bb537d71d7bfae385594cc6f6c64383bc20066a7c63218e2a774b2fd6b20",
        "1018b37702dacd2d179e5ee35d8c0266750584f4927743fab42587cceb05cae4",
    ],
    [
        "113bf07344cc93b53fd38b795a0d86281dd81217321b6559870392ab2716a13",
        "2e9ed548fcfbf7f3ea81f7aa7ecab3ff4eb53cf7fe38af26692615859e9bf0f1",
        "1d75933067a2ed144fc401dce8d0c579481fbefabfe124200f68c3df8f00e8e6",
        "236831787d71aa00dcd74f19f16b0484285a91d18642e80514f32988403fe779",
    ],
    [
        "ebcdb5b70661104e2b2429808519379bd5f6851cc51719f3b67c6332a6353ae",
        "1b9bb07c309bf441968c86eda14538735c308738b7ba8631888dc2dddf9668fa",
        "25c6226807def223ad6661dab6eda28c09b02e1e670dcf78f24ee657923695f3",
        "2716583fac0715989e0b485090ecaaa77dc039253d44d606834da4837abd7b67",
    ],
    [
        "111e45933409d6542ba435d95390a4d98437e54f1f709fbe90f2171c628fd773",
        "2c6ae9d21fa30ad7435685be3ece9dec89655b48b2b7af20476b43f399bd0b31",
        "1be4d7e97c7518efb97b99ab9a728c1b86f0a3d359d99a47c363684da22b24d1",
        "1561ebddb3b2ad5ef461cfdd50bc51dd3f4ca7cb1fe8902cf6ea3adba5d9e86",
    ],
    [
        "612d7c423473d65e013fd4bacb71c7e8365d2db2bf6e08b33840a7225e21bb8",
        "10dabb2d996946ed0199af99f6d946e4007dd3c03c3de67e3ec7e1b1515598bc",
        "2d531d8a7ede8ffa487997be1cf3c45cbd44f65ae2065d13f74bf1415423d748",
        "5f46ab8a53e6892a9d110e4f66c779c10a732f1e1779573b9d2422e1a0ba5d9",
    ],
    [
        "2dd02c6706b661e3ae5db3a6b4a624268ae57638a90f15e6cb2118b7f8697b83",
        "2d91831586e490793177fc58f803fe1a7fd14d664fc590c2a16f4e4a6568472b",
        "6a03249927e220c11a67b8c912686ce47691875dafbdb41a8477ac07d0bd6f4",
        "272e6f4f7f66d477ce498880e5cf5bc90240c3310f2cf8a46b4ac9b38e47088d",
    ],
    [
        "1a7e064c797f6af3853b387aca8bdfcb558e0a5f094bc262eeb3ee3f183dd5ba",
        "1b1ddfbde1cceccf2a130da41b61a67b57993446ee8461c1610af8f41c293d87",
        "14aaa1882db72398a7b6f3c1e6a69bf1138ba1c36901f692e51bc94954dda57",
        "1ce7ed54b9e85957a7c4437376bd2c5f8dcc2e37a90f3011a6536add9136149c",
    ],
    [
        "564656d8f0789a2837b27a15a8ab8de7f070bb511e369e109ea0020b156d127",
        "2c99abd76b9fae038d67f108cd2db2bc8292be6510832e7fd8801b76da9bcc27",
        "78569377eea23ae770563454cfee1141de2396c60a750501bf7f9987e595af9",
        "233752df4bd8fa8335fa8bc19d2d790d252daa2ddaef1ac566e654fc1c9baeee",
    ],
    [
        "4e14431805f55da9522cdc3a73ddd99e0bbd740f6d76c1443a85812ad36663e",
        "14c339cb0316273bbd1f77a97fa7ed3e1b4843ec586b030e6fd80a3bfbe3f370",
        "2260ca298f4347f283113a185da36221a3f6fd1af5fc450598571ba9c01ae0a4",
        "ea8dc22bf8a008bbfe9f7af4f889dcb3644f3077f725b7e2fdfaedf0f6fbe5b",
    ],
    [
        "2d80f23b8ccd4e439806955fdbb56086cc10d86b3922cefed726b3d2dfde1270",
        "a7d94e453abd93ba2f9604d37fc7db6e2ccf4c28578e4327a9c41b1dddc2f65",
        "11bc16aa3b6555156322221b65de6ac223bc01072635a3308167872f6c89794d",
        "22331bdaf1b39b88b14543302180533b589117d0771aa21502aa210162317ee5",
    ],
    [
        "61ba94c97c13475ee173c0bab112bae92f977bee803c535e2b8170a2126fc53",
        "16f3b2a425ca661a633d06920b095f45d3eeb6918fa5a0ab195a3116a2611705",
        "2ef71f9cf9fcb5f918926e4a8d48d9470042cb63a10ad70791bcaa3ec5758492",
        "dabe67183631deb43c96f476813c7561237b345411fa282e58b1a3c60cc004c",
    ],
    [
        "2f515a5a06593c9141173680fcc868455060c4801560a068fcd9e12e2787ea38",
        "1a3a8a3cfddba5696b7965bbf376fd478f57a4a51824bcd9643ea6d0da3d951b",
        "28f618dcc2c44981bcb24e2ef381146eb0b6ad9447f311e1ce348a77fee63068",
        "8b096984dbfd82d1011b1b76e95549da674b417e62dc35df5beb1cd866f953c",
    ],
    [
        "156ec0fdb45d84f8b64db2b966c66e7331b601ea9ecd7fc00425d6066513041d",
        "229c59452f364e8765acfcd611d4708137e8211bd83bfb54e5f3dcb70b2c7da8",
        "66e0a371d765b4fccbf6aedb47ac69c4199fcee6650dc2aacc35ecb533642f",
        "163131f4ffa0d0cdaed52734f749889325b5e20ada87d784e98b08a3fba48f1d",
    ],
    [
        "962c2c35f1f25f78e264651d6cbaec1c6ec4c14d199845bc54fcf38f8f6f370",
        "2dfa38d8109219feb123808a2e6ca054e03fdafdef67a4c8c9b27eb7183ec595",
        "1a30db216842e44376e3768b37ce33e6f32d0ee4cb26cb8adeb9cde381596d70",
        "e759fff3496d21d932409c4aab514fed94e1cd6359f33f4abfcadaf70107512",
    ],
    [
        "2daf65793389ea7d8ea538bb0e9ea33e435d329ee2da3032cec656c5a74ff8b3",
        "132ca4ee0394f4d324822b5e20c2a57c8e543276e793e885a9c0a8befb19ea8",
        "9714e59c5210072b20311e81b2e2d5f0c32b8d03ee44a90eb4bfa8fd59f890d",
        "65dc629146f26b9c537d32ad474d069b0b2cc5a1fb0c55b9479d42b4c9a76b8",
    ],
    [
        "1a9bc2926974e023560407aa5e253630abf6dd6131b6ec23aaf6a4d495a18c1b",
        "10e1f2f3158b6031a1e1b1896b59c9886c64e90cc1359d610ca74345a90bd123",
        "c60227ced1c30eededfbf2ce700dc5914f6bc4544320c017c722f98ae672437",
        "badc8dad5d5c150d5624bf5c783584e2cb6c5763aa2c5da76a3b8710e2ab5d1",
    ],
    [
        "23ec1907dd9bc62b2fab4c4968974be43ba4942f6073b709937908b082c17722",
        "21c7fa47b70bef838bfb5b6e6d28490a54a029977eee4e7ef0d2c9903555683e",
        "106d192350ec89ffdfd66aa2d764e3b6317d040fa106a766761b7fb0673df106",
        "23ed04f7b2b8f285a262811c868f402c9ebaa6e2303e177bf76c73137e48fc79",
    ],
    [
        "2a08dc655194298e614ff6b592deea77da2272d1734ce3f375b09eb2a7c79990",
        "3020d06ef7043863584a9c71bd3b51b116080a244af6a6ea4a9196d97c28e3da",
        "8aaea8ba6d16d1e8ceb5a615cc6212dad1cb3557e0ce50caed8192106ca679f",
        "2549210967dea999329f5d1a501e1814f2957a30c6f330eb3012267e4b897e64",
    ],
    [
        "24d052565b081edc931dd03238ec525109f146a233b9056ff1bd56f0aa455621",
        "1a5687661ac862673cb63e390491da46f7be6fd6bb4a19ef3671cf8da6da3bd6",
        "aa76e965d5c7e34945d917f1cadd3424657ff788d6244a849bae1165b9d149",
        "2baeb7d4e135abc493f4dde370f6b6e70e0f24b780ecdf02c12a0d804a3e6884",
    ],
    [
        "2d6c992f138e5f916c1d05c47f781b3d72142ec375811e835682704406b5758b",
        "2ab821dbaa8a3fd3b01329ea168ad30b2a040cdc134d57bde572b0a52542608c",
        "3a50f82cc21daf681b5e40a116622495491a39c245ecd67d2e3998f0ff03fb2",
        "9ad7bb021977acb7d6564c4190a10714cd7cdac9a71eba42b463b857ad6e2f0",
    ],
    [
        "78046549bcf35024d7ae74f9ca6942c0464b4ca7e841d428ad76e17004a319d",
        "22e009ba22db19831ebd12a6df41826823709fe31eacd93a7b975128b94efa87",
        "27ccd256b1ac5acfa8e60e4af3131b290f1de450c58a0974e8ee5b61c7bd3bba",
        "1aed94c96a7c4e6ff1ec7c2b8bbffff029e3d36701c92ae68d04f4e1b6c25a2c",
    ],
    [
        "2a3c6b0513048e6cd5d5b157555d5a5086ccc55b098dccaf137747740308788a",
        "1c468ddd99c37c8ab71caebaf243018d956668de98561f0ce96f41b0bc4a752f",
        "28e375cf104a15f0334e90f2b07783d20118dc2efc8ec4b13dbe908410547f93",
        "feccf18bc022d05698969e4dc1f1dc864d2b83aad76dea33de43db1724bcb59",
    ],
    [
        "f64deaea45cad1811947e603917a2195d3795b1457dedc480c84398a3537a4f",
        "24a3c940fe82c44e4b5812f6cfc17522c3d6788a90ad45ee0be58bce36ded204",
        "225b51d99058f9867ce5dc5c7900dff1b0e7aaad80a915c6fef35909e8a9d3dd",
        "21b1aab06d9779cf895f649e705c173be6307ceecce17edf95cfc699dd77c109",
    ],
    [
        "1c8740dadaa089188fdec5f00bb46833947ec2476412f7416ab6de2dca6c1e23",
        "2963b466ac9a4958337ca1e06391a61bb53b2d54180b4e009cfb241b27556712",
        "1370533328c2e435178a2f6e077e7b02da4ecfb8578bfdab27e605e96b23b45c",
        "bb6997030738fb622dee269ba3cce73897bef8396780669c391e835f8944948",
    ],
    [
        "228a524df45bd798d2d67c932b0ca679b7955a2ad03ddfd3fa0004b7975adf8d",
        "1aa8921dcf5e9b7a33eec3b6b30297e3e7e7991ef720fa57cdedd2af813114a1",
        "e2bbe6ec80f28bca70348c6fc165e3d622c1dd6a27a930d1b0232235a2ce583",
        "2ea9f5a33e9ffb764e79a7f3995ed9340309c64abd290696f9f2152eecd56370",
    ],
    [
        "1c500d2062d17b20c36df1365d2ab36cc8ca91051f1de858d0e927f59c965a2d",
        "5b2a321568246c84301f92e3f95747db7b175607b417a8a8b187060bfa89822",
        "1daeb58b751903f4025f115e138455160722ab23f1053ed286baa40aaafdcce7",
        "2ac7495e028dd215f993ad17854248e0b6ecb71c4bb839b212c7d933e81cf3a",
    ],
    [
        "179f9a1b30518c9c186a32e4a2055855ef71eee78fb9c51fbc13af08797a7cef",
        "2604a26840d102b6eb95e28a8db7cfb463755e9b76cdf442227b0584c7997a2",
        "22f26fd0164296fdeeb95ff3222c1c0b5a1644dc332433a8f2055d51725b5eca",
        "b45033c8075661ebd1be257ff50840fb8d393ca7a7b3ec7bbbd903a188a8513",
    ],
    [
        "2b989e13d7049013228f9fb3b7ea985139fd1f709ba7690a2d798e865c60d03f",
        "1bba7c68bd8cb397b1f8b1477558a7f963770aeaaab2486c0c6605c69d6adf6d",
        "2700dd41a44b892c414424f083c15b4728d06bbab5282504ddb6512dbee57346",
        "2b83c16b397d3c2c189ca4fadd173d5523bc9377761d5d9fc6b39841cff8e3c6",
    ],
    [
        "2eeab781af85c839860b5e01e28b793854212001ed3f32e54994e897f64864ea",
        "20370c8769a18d1ac6c268363257a03d8ad5505f46510f4f4c54192d3613bc52",
        "111300fc84ac66dd43420e24143b8055194ebf556ac3aa9b6b26a5b0b01ab810",
        "e9f392c5bf8b4a9489d01aaaac581d0d1d5b43e856d52cc8ff57168ca4e83d4",
    ],
    [
        "1de26b7f6a455171f0c4d514d3022ad7a8c8985bdfcde4cf58def7a7aa86c4e1",
        "24dfa6a41647eba78bc902bf8b3f6f2fd489b72b435df0fc54c04ce8ade60ebc",
        "f277d173bdb5284b8ea40a0514fd72b1b8e460d9d9b314147ce5595968aeeba",
        "28b86fa2140fe55d4ef64a4cbaee2f99007c455ebc2307b574cdbff0f46f8932",
    ],
    [
        "2c9c80e66d9d34cebe7d79efe48858040fc0119c25fab048af11023ed76a7f73",
        "2b5cbc09a01846a577b67472001f7e5ff808d6f170485a752dae2d60af3a4311",
        "f72f9254ea370e112e5deacffd2a0e20b62f683a295a94faa37cfc72f62bc2c",
        "291cf882917e273c2b56f6d66693005b6659ba78abd00ee93dddac1bdc2864ea",
    ],
    [
        "1aaf2f113f25e745dfe17efb3f34b8d641e1610edf2ed9c7598f194ecc739ee5",
        "29064d08455ea15fb378275c8037df1b9ea2cad149450afa168e7a4f8ab0ec28",
        "133df32e84a0d65a31984b3dbf28a5633757d9d3459aff5f55fa279e40c064d1",
        "209d19243b7f5d4ce2d22d3895cd00fb25c221894faacf32311da15c9ed08eb0",
    ],
    [
        "2edbfd78d5cb2b071cfbc424fea8ae1101da95dee92e77f12a1d9f4654edce0d",
        "21f483cb868fdb0e7f5a050a41817ee126e64e2b54d08c6911a5024d917a54f9",
        "2f13d94a8e15a07f29ca45cf2b72847aff7b190c99f098ccf2609dd4aac7a63f",
        "278f639dae93d2c3162f648d04776db50755208763f64eee8087387e6280c480",
    ],
    [
        "61cd413dc3c7fdce509f961543e780ac7f957aa94329f1a6f0d8ecc3e89eae1",
        "2d2baa73fcd65a37ca9ab26ee0ef1c8be9d69c5e749f59d61108ea56aa9931c4",
        "12bbf5d32d9c807aebf13fffca697b5712452f2d8aaa86d3247d5fa4ecac3dd3",
        "fc13d1f04b0cda99af1a978c4f0b6da6e3ac0a29b079f907fa4b603b8177657",
    ],
    [
        "238834c53547435aa8fdd674608c7e47eeb2f08154cc12552f2c4cee230eb8b2",
        "892ccf3f467e2b3e27150d8746378f97a3f45b0a2831cada080ca86ab7957e0",
        "2958655c11f729faf83467d4d3f0c4228b8f6ce0a084bfa8c637632efc77bad6",
        "1572681e9fc6fe0c11619ddc82bd759bc4a98b151d46ee43fe71029487dc0313",
    ],
    [
        "4d11b05982b73e322dd58fe530e469fec25274016a0d025a5f46d574ab6341a",
        "10ed96a2a0a23984e228cbe62a1c4ed855f0a86017d1aa6c9b66f4d50975a253",
        "95aaa32609ced4763d01b569a0e074533201db0a003d0f37cbd6db4880b9de9",
        "25fb97678cc56e529f4fce358ec27d384ea0b545424f8d06776fbeaba44fb9d9",
    ],
    [
        "1e0f637ebf18e8ac1aa41c3124345dd0245f4f8b39ba19398d72209b8365b20b",
        "2ece63025927650cc1b7cb4bb390af4faf766991c016a7a7b9c849202c8445a4",
        "10831e3c14439bc0b8e17846d46d08bf414a57fd2cf5c40a9fe4f502fb9796c3",
        "1a1e158d6a9d1964d8f23884e0017108f1ac0afde43f87b4e58d41d344a598aa",
    ],
    [
        "28ee857f23ecb8c91843993a85760fab2747044c2f69591ae38921617c682265",
        "14e5ff48a0f8f3cdc1f7128739d7aea80f1c8314ad288f9c8d0295b81f2cff7d",
        "108949c664145873ef4fcb8a3c6a05d3471baacc6c8c983763d2819edf8ae4ba",
        "2e578f3024b42061bc29446d04068d755f32256ddfcfedfd1d35f0b518f66cc5",
    ],
    [
        "242d74b7a2dc2da0ecde93a45d52254c6e8718989ef0edad463406e9fcb753b9",
        "1c640ec49e7000945504aa84a9e3cbc306d7295568020e5212ed0c774a42df57",
        "268eec3a6f9fc4784b22993fe2cc8f7c60dc4e58972e9ff80ca6a6e49fe6ba2f",
        "76d04514f013c69bb60658d19f18e52eb588f5de014ddee3834edc82846ea42",
    ],
    [
        "a3f1e7d5ae237e1c7f53d0971cf0696758fd225cd266ac895955dbc06b21330",
        "cb86af38c92d683b41e929c9dd6dcf2a4e4b942b291662aa1731ac568221036",
        "1a43a78be3b40323e4a3d5dda2a6e4dcf8c0bdd1384d69d92a7426dafd1651b9",
        "16b9f8dc3b33064edde61ebb0b353036394ecc19283ed3646cd31a6a2f2dc3eb",
    ],
    [
        "209b1c68b9ead282cf791cccb7aa68de7c6f0b15b3260ec9face59ac49e29a85",
        "1fd27ba0fbc68d17126e0fa10e14341dfac3ec65f047c9174535ef182e2d6ca8",
        "23e3faf9d76e77cb1dfd2e8255887063ab462a52a480bab61549923371270247",
        "986f0e5c79e9e01298b690439e0c7e4ae5db4ae87f6ac3beac3744e20d96383",
    ],
    [
        "d5fdc49a19d8e2aa40878fb194f1115b79bf0ee82f2a5d97dd7f01de54a7421",
        "1aa790a0169ab37dd8096c3e97bbdb4c143b9d195bc1f3c464617d86256f33c2",
        "28b07c7ef76f85a1f78c9a54a72843009044829bcf992cf1bf08fed882c10dc3",
        "3376ba9d0820dd3e7218bd19480c7d6a99dfbbffd9df918d110494daef09bc",
    ],
    [
        "11e2d61254e1ca6583b13394592dc00db29f0f691f9d51d226ac8148231d2e2c",
        "106149a9db45e4eee9c1cb662da36188b33eb2d09bc3ae5b8e17ae9f456a2ca0",
        "66dbeb66da7f9d201b7889a6553fe03977764b3de0198f2dfea0e884b4e6dcd",
        "283a2870e35f74ae930258674383c44640ab16b27dd5e888d625e410679cf7d2",
    ],
    [
        "25791e3aa7e5538cac24de2b31aa2b7697e530bf52734345b732ac2d083c4a03",
        "1c4841c86a32f75cf385122927b92c13820a94e17dd69b33c2e95d27b1e83a07",
        "63242a0bc83b7dd84160aaa7e9cd5fe464d6bfe2ef92efd2ba1a1d83da2b3ba",
        "2ed3f7b9e7a77a86d5bf21ed5f16392a363a6f96a4ab67fd9e081d2bfa5ff272",
    ],
    [
        "28d42a532335b11aed64f1a4446bd7733ce73ba7fdbaf9aeafe3fd466581a42",
        "1aec37c8819c56f9906fa872ec023f6b382d9360ccfd8459a9ea844ee2f258c7",
        "24274f97373f399881ce54a42fd84f86d12bccc1b0737aa70428d5ec0c41cae8",
        "98d9a2913554f52c90cbfd79c01136231fe71e068943982e1359a3e0fb43992",
    ],
    [
        "2c05a0e6a125d5bc78aa7abc49f89feff5ab8f5d144097cf2a99cc4ad72c2944",
        "15c62f393dfbda3c71a9f37c259d054bda592264f0c918e5f025a956741aded0",
        "2b538d1846b740ab65486aee0d5393a1ed27034ce07dcc2b73b6c3e2b06c5450",
        "1330b590a0e417f0ff46c2434654878f0f0c28ddc83617b31b1e0b2f1b368799",
    ],
    [
        "2f59281933fe0f009211901e8e42bf9ea7668e0433fa22a3aba319b63ae5347c",
        "2a9b15df6df00d62e22caf6dc95816578fb0ed570310a82c1e3e9398f375e489",
        "2ffa3a8c44bb30b1e35c46b3037dadc75ee53b84f7dbbdcba328e47ea033e29c",
        "a94ee05176fd64985b655ab8ad17103357d3f73b969307a9f26738920206c",
    ],
    [
        "bd19310a2dce11c05ac6a77831966e190ca769a89fdcfe3ff42193ef50ccc5d",
        "27d909b2b6881e8e2507c1e90134a61e698cd7acad030445a1d4079e27795f1e",
        "620157614643adab679213fc38e7a42e1278444a6935656d40f35b11363db85",
        "32439196ee3d842669953ac5f944387be898d737b95c71f629de2485f6b2c06",
    ],
    [
        "d2b9a832509d6d1a742c0884fe01027265f3d5663baf232283be09c97534f83",
        "13ef4d36e5b57c433b845972f190aec5d9e14a0e0e28b0823b237327873bedaf",
        "1cef47fff27a1ec3fbcc3efbfc707e2b8ac433557b8e45b13ef64ff3399622c4",
        "17b28362fdf51ebb06e8ac06499eccf5ac26369111f49ce22e274f0fb44bd6ff",
    ],
    [
        "1b2a15359a010d4095402ddd147ece41d050c67112fbf3462a943501131444c5",
        "1fe3456e0393c609901e5cf8e063dfec7ea16f23ed9c2d12708a69bf1e32fcfa",
        "18755da83325a6a46e2563f5955a1a7357d806ee3c0e68d224fb6c0c01b6f389",
        "199ecd5106891e6fdcc851ddbcfdf5a00dcae557fbb1eb35768a32b05e6d17f2",
    ],
    [
        "3f7518681c232de913b47c7d3456bad512d584c900f23960c8a79a9bed5d3de",
        "d3f232b6699a9cae11174e9090549343c4fdff1536e9e736a9de15401b729f5",
        "572d0cdc83bef48484d95ace3b8462eeb63072fdf14b2c1cf6cc62e0dd96a28",
        "2b6c93e3a6395adab9ce43f07c0b6c8b2bd95c2be52f4d00f92a18f5bdd7aa22",
    ],
    [
        "2ea65c00ced2a65d2ce8ffd75e9f62aa84b7ade4eb60a61e6db8fce3001f2b19",
        "29b340093ecde28dfc7cad102188187ecce4eef23bbff0a72664e93d80f3f1cf",
        "242bdfd08a82f0866dbc594c4aebe8c7c4e0b3d6e8df934a6e7097c100e795c2",
        "925bc2a085c1d1f9239bfc4707c90528784840833a2dfc985ec79103f9abad7",
    ],
    [
        "23acc0629d7af3525ee51a0f8f14cbe8ad79434ec16a077186af8c26813341c",
        "1ae508dbbd406bf9c1fa251f598c0d16c36b01c10caff9b745718ab908f113ff",
        "1872ab4f6b91daf22b4dc94d1b6777e711a2589a4b1af9afce1bd2905b9fce4f",
        "2707b0e3d7c827813db1bab3d23631da2ea400d009c0743ef2887e59797f6608",
    ],
    [
        "26219592f40f9ca5b281320df3381eabaa70db90db9674dd30b31f17771c5a7c",
        "24461738e62962b28466c4fd7e5d3ef482f85bc445980534d34a052566073fa1",
        "214223e5f1733cfd71eea7ac71831c5a1e5f6f5e909e31dfed63d945632049b3",
        "d30075da5875d9bdbbde4d79a5923a3a6e6a3b1be4ef93c17da2aadee26da57",
    ],
    [
        "314d5d1ac702d7c10e519e4bf3c49d58baafb7a5ca11f1b9bafa60e5182c5e4",
        "6c86f917b0305f41dcdf7a82a5aabf336d30c8ba35b7c8f37789cdad5c0d848",
        "2fec1e2fbe8323548e4de1a56507a6d19c3cf81e72817bec143ef54be7cd9ae4",
        "25c8af023c225b4e7dd591f62ee38101fb985379ff510dcdcd26665d310ede02",
    ],
    [
        "6eeed79ab0759d75ddb99537ead0bb7f31fb57603cfb135c94699c64f2f4d12",
        "d85d68a3f22c8ff8c0638f1619b82d738fe8640d9da0bcd0790d68b19c179f7",
        "14d3d5529efc0bfe395ab7716dce8bfc563f29bf4156e884a3a1764ada6491ef",
        "b57727f644c1e0fc8c640b2fcc59c1178bb72c990e3c5c38e6f308647b8b56e",
    ],
    [
        "9dcd47311d2edc417382f2715aa0fdaa5f71fb004c80ec662231e3f88876fd4",
        "4af508e3d413c2cb312a80d3a1b426e3106eb4b0c850f61e3745cf8f86e3a9e",
        "19dfec31f480430ec3151c9f4d7534af6626a47458bf9b6b8e8c1b38c876851d",
        "198ddb62c15b0fa908e6e913f527198b1ae42cb7462b98b3d84193497c5ad4fc",
    ],
    [
        "7f9066a73dc52fa2eb46d92181752a2f9375fce654b3f4af4ade5e5e8b7e63e",
        "2f3b1d66eb66bed2a551722648d97b5906afa587bd863e0ba15f7df911cb5111",
        "2ba171301d6bf7e735488b13378f551434e06dd6803f17dd62f401e259f97583",
        "3aae79990b954127458c6423886a8a37a6169a7fc61be1be395f5a33d85eca1",
    ],
    [
        "ad32eacc93f435bc67ac179afb5496e83aac69827a065fbb99803b1048bda47",
        "2ec9b071d4baefbb741f41b0e44357a4c91025bf00713d9ef30ea1c4b41924b",
        "106e9cf7b61f8821ba8d1fe2cf6e8536f39d32082abb07714145d716319cf8c7",
        "2945a6e0a8c70f2726e2faa4f5752e10689a2a2d6199f48be80e633e29dc6b11",
    ],
    [
        "7cf5d43a231b6c5719e6c4ee044d1a09e656273d7b2ce4c7b50836e605ce27c",
        "1baec896aa976990b1290f6c37808eec6c9f3eea15d0a554b6fd2afe0b64c894",
        "19dab2a1e4c5ee08b52a110daca1436d03fa79fde563d64d155327b1f97f48fd",
        "9e75897928e02c6055fdd01b22e7a79685003da48b4b38ce33045118260fb73",
    ],
    [
        "c3c091cd13a30a798d6b287f412265d797e80e23c41a807dfa11e8c054d5fb5",
        "cf1ef8068fc3ec463cac464d148a33c74c82a4d51de2f5ff0676b7fbdd170e5",
        "e691a334bf61c507d0827b88bc5f82f27e312a5deb29eaae9cb58bd62bc5c3b",
        "1d7bfc8a543154ca3d12be64dcd80992ae006c0cdbf192fb97b7fa8e3aa71e39",
    ],
    [
        "ded37a5efff8ff636ea5ad0c30093b80dc28b457b9ad52370aac2e188f37698",
        "36bcfc2bcf27505cc88fc5e6218e2d4fd5ee8b23c98e8cbbf852ad2611baca4",
        "1641836a79c7ca04f0c2b29d225e56e102178c19a5965cdf02de6e6e446bd461",
        "3779af443be99151f4836f00aabd41a5a1c289f176ea4aa91e07a3d8435d31b",
    ],
    [
        "b71ba7730ad8012068f5737e54b0bd7e92c735e03c30712d93ee8486f3a183d",
        "de9ca0947d580c713bf24fb40941c0a8c340004914270f542dd8b6ede7cacec",
        "41d2c5fa5e79ad33436630a8577eca38844f82138faf94f2e98f1a22233643f",
        "1690399cb9b6a2c3e8af979ebcd9c6c1a92d2b9742304891ce07378bbd40e224",
    ],
    [
        "2d6c298d80d03fda973d6fa14858d536a678e0da8db46752117d9f3bcb37aedf",
        "510517c1626e24a7c6ac0d599d5b18b9e7416b3b821735b5c80c637801e70fb",
        "288999ab6eae8cd63ea3df7a7c954913ecf2ace7cf5ce0d3491d052b20e66be7",
        "25f7b524b88ad8604cdb7ef593b0c859e9dee8a9a44e358a4bb2a063b9f609fd",
    ],
    [
        "22b4e94be8d1d89ab5884f29da25f99b351bf73e2561b3b9f592123341e55e64",
        "2e146d4ae8c2dc56203df57047113282bf9cc3b707d26c898b4c38f76c591545",
        "9c197eb928c62b8b2c84656513749abeb4e7f6c4e1d411e995cd7d9a777b0ea",
        "8e27a7c22ebf0323b5e746db74ba8f6b891397e5758454d980c9a7dc930f19",
    ],
];

const MU: [&str; 4] = [
    "1d47807610c963b12f2e235ebacd438e157cff7c33482dbe6b733097a824c94d",
    "e7e08448152adb953d8a60c0e4e45145c5fac35ebf745fdaa057bda517ebb1c",
    "1be7cd314c51abf385f831bfcc28aa364832f3b59508972497530ea33d36b61c",
    "14671b98f3555b4482eeefe2cd8be90e3d97b35dbffe7b929f59984915c20bd2",
];

const GAMMA: &str = "1ef8fa55fea355403e6681c182f661c48cab31e7cfe23af98c260c386df02b13";

fn pow5(x: &BigUint, p: &BigUint) -> BigUint {
    let y = x * x % p;
    &y * &y % p * x % p
}

fn add_rc(s: &mut [BigUint], rc: &[&str], p: &BigUint) {
    for (x, c) in s.iter_mut().zip(rc) {
        *x = (&*x + n(c)) % p;
    }
}

fn external(s: &mut [BigUint], p: &BigUint) {
    let (a, b) = (&s[0] + &s[2], &s[1] + &s[3]);
    s.swap(1, 3);
    for (i, x) in s.iter_mut().enumerate() {
        *x = (&*x + if i % 2 == 0 { &a } else { &b }) % p;
    }
}

/// The quadratic S-box over two elements (alpha = beta = 1).
fn sbox2(s: &mut [BigUint], p: &BigUint) {
    let z = (&s[0] + p - &s[1]) % p;
    let z2 = &z * &z % p;
    let t = (&z + p + p - &s[1] - &z2 + n(GAMMA)) % p;
    let t = &t * &t % p;
    let a = &s[0] * 2u32 + &s[1] + &z2 * 3u32 + &t;
    let b = &s[0] + &s[1] * 3u32 + &z2 * 4u32 + &t;
    s[0] = a % p;
    s[1] = b % p;
}

fn permute(b: &mut [u8]) -> Result<()> {
    let p = n(P);
    let mut s = load(b, &p)?;
    external(&mut s, &p);
    for (r, rc) in RC.iter().enumerate() {
        if (3..71).contains(&r) {
            s[0] = pow5(&s[0], &p);
            let q: BigUint = s.iter().sum();
            for (x, m) in s.iter_mut().zip(MU) {
                *x = (&*x * n(m) + &q) % &p;
            }
        } else {
            sbox2(&mut s[..2], &p);
            sbox2(&mut s[2..], &p);
            external(&mut s, &p);
        }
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
