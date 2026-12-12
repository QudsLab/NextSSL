# Upstream bug report candidates

State: 2026-12-10, after the ASan/UBSan/LSan CI rounds (CI runs 48429900381 to 48571485397).
Source of the counts: `target/asanfix/bugstats.py` over every `upstream.patches` record whose `why:` names a
sanitizer finding. A "bug" is one distinct patch (the same defect in several variant crates counts once).
Every fix, with its reason, is listed in `docs/UPSTREAM_CHANGES.md`.

Totals: **719 distinct sanitizer bugs in 732 crates** (323 algorithm families).

Downloads per month: not available. These upstreams are C reference implementations that are not published to a
package registry (crates.io, PyPI, npm), and GitHub does not publish clone or download counts for source repos.
Stars and the date of the last push are given instead (GitHub API, 2026-12-10).

Our copies come from SUPERCOP 20261018 or the NIST round archives, so each bug must first be checked against the
project's current code before it is reported. Nothing has been sent yet; every report needs the owner's approval.

## 1. Active repositories: worth reporting

Checked again on 2026-12-13 by reading the projects' current code: the XKCP, FrodoKEM, FAEST and MQOM defects are fixed there (only a
zero-length `memcpy` from NULL in XKCP's Cyclist.inc remains), SDitH's ggm.c defect was reported by someone else (sdith/sdith#9), and
SDitH's bundled Keccak opt64 still has the unaligned absorb. The UOV row is wrong: those defects are in LUOV and QR-UOV, not in pqov.

| Project | Bugs | Crates | Repository | Stars | Last push | Report? |
|---|---|---|---|---|---|---|
| Kyber (round 1) | 1 | 7 | pq-crystals/kyber | 1276 | 2026-08 | Probably not: round 1 code; check the current code first |
| XKCP (Keyak, Ketje, Xoodyak) | 7 | 14 | XKCP/XKCP | 671 | 2026-12 | Yes, after checking the current code |
| SPHINCS+ | 1 | 4 | sphincs/sphincsplus | 246 | 2026-05 | Check first |
| FrodoKEM | 3 | 14 | microsoft/PQCrypto-LWEKE | 177 | 2026-09 | Yes |
| FAEST | 2 | 36 | faest-sign/faest-ref | 31 | 2026-12 | Yes |
| UOV | 4 | 23 | pqov/pqov | 28 | 2026-12 | Yes |
| SDitH | 3 | 24 | sdith/sdith | 10 | 2026-09 | Yes |
| MQOM | 6 | 54 | mqom/mqom-v3 (v2 archived) | 1 | 2026-09 | Yes |

About 27 bugs in 8 repositories; about 25 in the 6 marked Yes.

## 2. Repository exists but inactive or archived

| Project | Bugs | Crates | Repository | Stars | State |
|---|---|---|---|---|---|
| Picnic | 3 | 27 | microsoft/Picnic | 168 | no push since 2023 |
| Simon / Speck | 9 | 12 | nsacyber/simon-speck (175, archived), inmcm/Simon_Speck_Ciphers (104, 2018) | | dead |
| BIKE | 1 | 5 | awslabs/bike-kem | 55 | last push 2024 |
| Raccoon | 2 | 18 | masksign/raccoon | 15 | last push 2023 |
| SMAUG-T, TiMER | 13 | 8 | hmchoe0528/SMAUG-T_public | 12 | archived (authors can be mailed) |
| PQClean copies (Falcon, NTRU Prime, ...) | | | PQClean/PQClean | 955 | archived |

## 3. No public repository (NIST / SUPERCOP archives only)

Lilliput-AE 19, qTESLA 6, GeMSS 6, Wave 6, Classic McEliece 6 (no repository; authors can be mailed), MD6 5,
KCL 5, McNie 5, GCKSign 5, LOTUS 4, RYDE 4, ThreeBears 3, Titanium 3, LAC 3, NTS-KEM 3, NTRUEncrypt 3, Lepton 3,
DING 3, HuFu 3, pqNTRUSign 2, RaCoSS 2, TiGER 1, NTRU+ 1, Shipovnik 1, PRØST 1, and 179 bugs in 148 smaller
families. These stay recorded in `docs/UPSTREAM_CHANGES.md` only.

## Notable findings

- pqNTRUSign signs only the first 32 bytes of the message (challenge(..., msg, 32, ...)): shorter messages are read
  out of bounds and the rest of a longer message is not covered by the signature. Submission withdrawn.
- NTS-KEM compute_syndrome reads the ciphertext as 64-bit words past its end (heap over-read).
- Simon 48/96 store 4/8-byte bitfield structs into 3/6-byte words (heap overflow).
- McNie, RaCoSS, NTS-KEM, HuFu and others leak memory on every call.
