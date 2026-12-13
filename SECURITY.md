# Security policy

## Report a vulnerability

Do not open a public issue. Use GitHub's private report form
(<https://github.com/QudsLab/NextSSL/security/advisories/new>) or write to **<Qudslab@proton.me>**, with:

- the algorithm id or function, the NextSSL version, the platform and the language package;
- how to reproduce it (a small program or an input file helps most);
- what an attacker could do with it.

You get an answer within one week. If the defect is in an upstream's code, we also tell that project.

## Supported versions

Only the newest release gets fixes. NextSSL is in early development: no external audit, not for production use.

## What to expect from an algorithm

- The safe API reaches only algorithms of tier `safe` and `standard`.
- `nextssl_root_*` reaches everything, including algorithms that are `broken` (MD5, RC4, broken post-quantum candidates, ...), `legacy` or
  `unverified`. They are there for compatibility, research and testing. That such an algorithm is weak is known and not a
  vulnerability; a memory error in it is one.

Fixed and open findings: [docs/KNOWN_ISSUES.md](docs/KNOWN_ISSUES.md).
