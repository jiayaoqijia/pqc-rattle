# Security

This is an experiment, not a product. It has had no independent audit, and
nothing here should protect real data. The README's
[security section](README.md#security) lists the known weaknesses.

## Reporting a vulnerability

Please don't open a public issue. Use
[GitHub's private form](https://github.com/jiayaoqijia/pqc-rattle/security/advisories/new),
and say which crate and commit you looked at, how to reproduce the problem,
and what an attacker could do with it.

Reports are handled as time allows. We fix problems on `main` only, and will
credit you in the advisory unless you would rather not be named.

## What counts

- A key, ciphertext or signature that makes a function panic or never return
- A forged signature that verifies, or a valid one that doesn't
- A wrong shared secret, key or signature, compared with the standard
- Secret-dependent timing in the source that the README doesn't list
- Undefined behaviour in a build that Rattle has proved

## What doesn't

- Timing that the README already lists as variable
- Secrets left in memory after use
- Using a one-time key or the state of a stateful scheme twice, which the
  caller must prevent
- Bugs in Rattle itself, which go to
  [its own repository](https://github.com/anthropics/rattle)
