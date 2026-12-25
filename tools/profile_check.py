#!/usr/bin/env python3
"""Checks profiles/*.toml (CommonSSL, TinySSL) against docs/evidence.json.

core ids: must exist, tier safe/standard, evidence "kat" (rng exempt), and follow the quantum rule written
in profiles/commonssl.toml: no classical public-key algorithm unless it is part of a post-quantum hybrid,
no known-weak size (category 1/2), no id whose key or hash size is a free parameter. levels.not_strict must
be core ids; [compat] ids (owner decision 2026-12-15: classical and category 1/2 algorithms for interoperability,
never in the strict level) need existence, tier safe/standard and evidence "kat", but not the quantum rule; a profile with level = "strict" must be a subset of CommonSSL's strict level. Exit 1 on any
violation.
pending ids: printed with what still blocks them (missing, tier, evidence); never an error.
[impl] maps a core or compat id to a faster implementation of the same algorithm (`<id>-libcrux`, ...): it must
be a different crate of the same id plus a known suffix, tier safe/standard, not a core id itself. It is
used only once its evidence is "kat" (until then a note is printed, not an error).
--list prints the core ids, one per line (input for tooling)."""
import json, re, sys, tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ALLOWED = {"safe", "standard"}
DEFAULT_ROLES = {"hash", "aead", "kem", "sign", "password"}
# Shor breaks these; allowed only inside a hybrid (id also names ML-KEM / ML-DSA)
CLASSIC = re.compile(r"(rsa|ecdsa|ecdh|ed25519|ed448|x25519|x448|secp\d|^dsa|^dh-|^ffdhe|sm2|^libecc-|schnorr|"
                     r"brainpool|frp256|edwards25519|edwards448|curve25519|curve448)")
HYBRID = re.compile(r"(mlkem|mldsa|ml-kem|ml-dsa)")
# below NIST category 3 against a quantum attacker
WEAK = re.compile(r"^(aes-(128|192)|ascon|aegis128|sm[34]$|md\d|sha1|sha224$|sha256$|sha3-(224|256)$|"
                  r"sha512-(224|256)$|blake2s|shake128|cshake128|kmac(xof)?128|poly1305$|ml-kem-512|"
                  r"ml-dsa-44|slh-dsa-.*-128|fn-dsa-512|hqc-128)")
# key or hash size chosen by the caller, so the profile could not promise a level
FREE_SIZE = {"hmac", "hkdf", "hkdf-extract", "hkdf-expand", "pbkdf2", "aes-cmac", "aes-gmac", "aes-kw",
             "aes-kwp", "x963-kdf", "concat-kdf", "aes-fpe-ff1"}


FAST = ("-libcrux", "-aegisc", "-ring", "-ossl", "-asm", "-sodium", "-s2n", "-native", "-linux", "-avx2", "-graviola")


def load(profile):
    return tomllib.loads((ROOT / "profiles" / f"{profile}.toml").read_text(encoding="utf-8"))


def ids(section):
    return [(role, i) for role, xs in section.items() for i in xs]


def rule(role, i):
    out = []
    if role == "kex":
        out.append("classical key exchange role")
    if CLASSIC.search(i) and not HYBRID.search(i):
        out.append("classical public key without a post-quantum partner")
    if WEAK.search(i):
        out.append("below NIST category 3")
    if i in FREE_SIZE:
        out.append("size is a free parameter")
    return out


def blockers(ev, role, i):
    out = rule(role, i)
    e = ev.get(i)
    if e is None:
        return out + ["not in the library"]
    if e["tier"] not in ALLOWED:
        out.append(f"tier {e['tier']}")
    if e["evidence"] != "kat" and role != "rng":
        out.append(f"evidence {e['evidence']}")
    return out


def main():
    ev = json.loads((ROOT / "docs/evidence.json").read_text(encoding="utf-8"))["algorithms"]
    names = sorted(p.stem for p in (ROOT / "profiles").glob("*.toml"))
    if "--list" in sys.argv:
        for n in names:
            for _, i in ids(load(n)["core"]) + ids(load(n).get("compat", {})):
                print(i)
        return 0
    bad = 0
    for n in names:
        p = load(n)
        core = ids(p["core"])
        dup = {i for _, i in core if sum(1 for _, j in core if j == i) > 1}
        if dup:
            print(f"{n}: duplicate ids {sorted(dup)}"); bad += 1
        for role, i in core:
            b = blockers(ev, role, i)
            if b:
                print(f"{n}: core {role}/{i}: {', '.join(b)}"); bad += 1
        core_ids = {i for _, i in core}
        compat = ids(p.get("compat", {}))
        for role, i in compat:
            if i in core_ids:
                print(f"{n}: compat {role}/{i} is also a core id"); bad += 1
            b = [x for x in blockers(ev, role, i) if x not in rule(role, i) or x == "size is a free parameter"]
            if b:
                print(f"{n}: compat {role}/{i}: {', '.join(b)}"); bad += 1
        compat_ids = {i for _, i in compat}
        if len(compat_ids) != len(compat):
            print(f"{n}: duplicate compat ids"); bad += 1
        ns = set(p.get("levels", {}).get("not_strict", []))
        for i in sorted(ns - core_ids):
            print(f"{n}: levels.not_strict {i} is not a core id"); bad += 1
        if p.get("level") == "strict":
            c = load("commonssl")
            strict = {i for _, i in ids(c["core"])} - set(c.get("levels", {}).get("not_strict", []))
            for i in sorted(core_ids - strict):
                print(f"{n}: core {i} is not in CommonSSL strict"); bad += 1
            allc = {i for _, i in ids(c["core"])} | {i for _, i in ids(c.get("compat", {}))}
            for i in sorted(compat_ids - allc):
                print(f"{n}: compat {i} is not in CommonSSL"); bad += 1
        defaults = p.get("defaults", {})
        if set(defaults) != DEFAULT_ROLES:
            print(f"{n}: [defaults] must name exactly {sorted(DEFAULT_ROLES)}"); bad += 1
        for k, v in defaults.items():
            if v not in p["core"].get(k, []) or v in p.get("levels", {}).get("not_strict", []):
                print(f"{n}: default {k}={v} is not a core.{k} id of the strict level"); bad += 1
        for i, impl in sorted(p.get("impl", {}).items()):
            if i not in core_ids | compat_ids:
                print(f"{n}: impl {i} is neither a core nor a compat id"); bad += 1
                continue
            if not any(impl == i + f for f in FAST) or impl in core_ids:
                print(f"{n}: impl {i} -> {impl}: must be {i} plus one of {FAST}"); bad += 1
                continue
            e = ev.get(impl)
            if e is None or e["tier"] not in ALLOWED:
                print(f"{n}: impl {i} -> {impl}: {'not in the library' if e is None else 'tier ' + e['tier']}"); bad += 1
            elif e["evidence"] != "kat":
                print(f"  impl {i} -> {impl}: not used yet (evidence {e['evidence']}; the next full run decides)")
        pend = ids(p.get("pending", {}))
        tls = p.get("tls")
        if tls is not None:
            known = core_ids | {i for _, i in pend}
            for key in ("groups", "strict_groups", "signatures", "strict_signatures"):
                for i in tls.get(key, []):
                    if i not in known:
                        print(f"{n}: tls.{key} {i} is neither core nor pending"); bad += 1
            for small, big in (("strict_groups", "groups"), ("strict_signatures", "signatures")):
                for i in sorted(set(tls.get(small, [])) - set(tls.get(big, []))):
                    print(f"{n}: tls.{small} {i} is not in tls.{big}"); bad += 1
            for i in tls.get("uses", []):
                e = ev.get(i)
                if e is None or e["tier"] not in ALLOWED or e["evidence"] != "kat":
                    print(f"{n}: tls.uses {i}: {'not in the library' if e is None else e['tier'] + '/' + e['evidence']}"); bad += 1
            print(f"{n}: tls {len(tls.get('suites', []))} suites, groups {', '.join(tls.get('groups', []))}, "
                  f"signatures {', '.join(tls.get('signatures', []))}")
        lvl = p.get("level") or f"core {len(core)} / strict {len(core_ids - ns)}"
        print(f"{n}: {len(core) + len(compat)} algorithms: core {len(core)} ids ({lvl}), compat {len(compat)}, "
              f"pending {len(pend)}")
        for role, i in pend:
            b = blockers(ev, role, i)
            print(f"  pending {role}/{i}: {', '.join(b) if b else 'gate passed, can move to core'}")
    print("profile_check:", "FAIL" if bad else "ok")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
