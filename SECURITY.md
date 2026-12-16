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

## Security releases

A confirmed vulnerability is fixed in a security release of all three libraries (NextSSL, CommonSSL, TinySSL), with
an advisory on GitHub. A security release is not held back by the rule that every language package ships together:
it goes at once to every registry that works, and the others follow as soon as they can. The aim is a fix within 60
days of the report, sooner for anything serious, and the advisory names the reporter unless they ask not to be named.

## What to expect from an algorithm

- The safe API reaches only algorithms of tier `safe` and `standard`.
- `nextssl_root_*` reaches everything, including algorithms that are `broken` (MD5, RC4, broken post-quantum candidates, ...), `legacy` or
  `candidate`. They are there for compatibility, research and testing. That such an algorithm is weak is known and not a
  vulnerability; a memory error in it is one.

Fixed and open findings: [docs/KNOWN_ISSUES.md](docs/KNOWN_ISSUES.md).
