# Third-party sources

The code and documents here are under the GNU Lesser General Public License,
version 3 (see [LICENSE](LICENSE)). This file lists what they derive from, and
whose terms still hold for those parts. The test vectors are not under it, but
under the terms of their sources.

## Code

| Files | Follow | Licence |
|---|---|---|
| `crates/falcon/src/{fpr,sign,keygen}.rs` | Falcon reference implementation, Thomas Pornin | MIT, in [LICENSE-falcon](crates/falcon/LICENSE-falcon) |
| `crates/frodo` | formats of [microsoft/PQCrypto-LWEKE](https://github.com/microsoft/PQCrypto-LWEKE) | MIT, below |
| `crates/raccoong` | [dogecoinfoundation/libdogecoin](https://github.com/dogecoinfoundation/libdogecoin), and Falcon's arithmetic as above | MIT, in [LICENSE-libdogecoin](crates/raccoong/LICENSE-libdogecoin) |
| `crates/winternitz` | [blueshift-gg/solana-winternitz](https://github.com/blueshift-gg/solana-winternitz) | MIT, below |
| `crates/slhdsa` (BLAKE2s sets) | [starknet-io/starknet.js](https://github.com/starknet-io/starknet.js), with noble-post-quantum inside | MIT, below |
| `crates/wotsc` | [kaspanet/rusty-kaspa, pull request 1201](https://github.com/kaspanet/rusty-kaspa/pull/1201) | ISC, below |
| `crates/ntruprime/src/sntrup4591761.rs` | [companyzero/sntrup4591761](https://github.com/companyzero/sntrup4591761) | ISC, below |
| `crates/lean` | [ethereum/lean-sphincs](https://github.com/ethereum/lean-sphincs), [ethereum/lean-xmss](https://github.com/ethereum/lean-xmss) | MIT or [Apache License 2.0](licenses/Apache-2.0.txt) |
| `crates/bonsai` | [valargroup/bonsai](https://github.com/valargroup/bonsai) | [Apache License 2.0](licenses/Apache-2.0.txt) |
| `crates/hybrid` (X25519MLKEM1024) | [zakura-core/zakura](https://github.com/zakura-core/zakura) | MIT or [Apache License 2.0](licenses/Apache-2.0.txt) |
| `crates/shrincs` | [SHRINCS/shrincs-bip](https://github.com/SHRINCS/shrincs-bip) | CC0 or MIT |
| `crates/uov` | [pqov/pqov](https://github.com/pqov/pqov) | CC0 or [Apache License 2.0](licenses/Apache-2.0.txt) |
| `crates/blake3` | [BLAKE3-team/BLAKE3](https://github.com/BLAKE3-team/BLAKE3) | CC0 or [Apache License 2.0](licenses/Apache-2.0.txt) |
| `crates/lamport` | the description in [stx-labs/stacks-quantum](https://github.com/stx-labs/stacks-quantum), none of its code | that repository names none |
| `crates/x25519` | layout of TweetNaCl | public domain |
| `crates/hqc` | HQC reference implementation, as carried by [liboqs](https://github.com/open-quantum-safe/liboqs) | public domain |
| `crates/ntru` | [NTRU reference implementation](https://github.com/jschanck/ntru) | CC0 |
| `crates/ntruprime` | structure of the NTRU Prime reference implementation | public domain |
| `crates/mldsa` (`Decompose`) | [pq-crystals/dilithium](https://github.com/pq-crystals/dilithium) | CC0 |
| `crates/slhdsa` (tree hashing) | [sphincs/sphincsplus](https://github.com/sphincs/sphincsplus) | CC0 |
| `crates/xmss` | key formats of [XMSS/xmss-reference](https://github.com/XMSS/xmss-reference) | CC0 |

Everything else was written from the standards and specifications that each
file names at its top.

## Test vectors

`hashes.txt` and most of `lamport.txt` were made here. The other files in
`vectors/` come from the sources below: converted by the scripts in `tools/`,
mostly as a subset of the cases in another format, or written by a program that
runs the source's code.

| Files | Source | Licence |
|---|---|---|
| `mlkem.txt`, `mldsa.txt`, `slhdsa.txt`, part of `lms.txt` | [usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server) | NIST notice, below |
| `kyber.txt` | the round 3 package of Kyber, [as NIST published it](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization/round-3-submissions) | CC0 |
| `x25519.txt` | RFC 7748 | [IETF Trust Legal Provisions](https://trustee.ietf.org/license-info) |
| `lms_rfc.txt`, part of `lms.txt` | RFC 8554 Appendix F and RFC 9858 Appendix A | [IETF Trust Legal Provisions](https://trustee.ietf.org/license-info) |
| `mlkem_wycheproof.txt`, `mldsa_wycheproof.txt`, `x25519_wycheproof.txt` | [C2SP/wycheproof](https://github.com/C2SP/wycheproof) | [Apache License 2.0](licenses/Apache-2.0.txt) |
| `xmssmt.txt` | output of [XMSS/xmss-reference](https://github.com/XMSS/xmss-reference) | CC0 |
| `hybrid.txt` | output of OpenSSL and of an OpenSSH server; [zakura-core/zakura](https://github.com/zakura-core/zakura); [dconnolly/draft-connolly-cfrg-xwing-kem](https://github.com/dconnolly/draft-connolly-cfrg-xwing-kem) | none needed; MIT or Apache License 2.0; [IETF Trust Legal Provisions](https://trustee.ietf.org/license-info) |
| `sntrup4591761.txt` | [companyzero/sntrup4591761](https://github.com/companyzero/sntrup4591761) | ISC, below |
| `lean.txt` | output of [ethereum/lean-sphincs](https://github.com/ethereum/lean-sphincs) and [ethereum/lean-xmss](https://github.com/ethereum/lean-xmss) | MIT or [Apache License 2.0](licenses/Apache-2.0.txt) |
| `shrincs.txt` | output of [SHRINCS/shrincs-bip](https://github.com/SHRINCS/shrincs-bip) | CC0 or MIT |
| `bonsai.txt` | [valargroup/bonsai](https://github.com/valargroup/bonsai) | [Apache License 2.0](licenses/Apache-2.0.txt) |
| `slhdsa_starknet.txt` | test data and output of [starknet-io/starknet.js](https://github.com/starknet-io/starknet.js) | MIT, below |
| `raccoong.txt` | test data and output of [dogecoinfoundation/libdogecoin](https://github.com/dogecoinfoundation/libdogecoin) | MIT, in [LICENSE-libdogecoin](crates/raccoong/LICENSE-libdogecoin) |
| `winternitz.txt` | [blueshift-gg/solana-winternitz](https://github.com/blueshift-gg/solana-winternitz) | MIT, below |
| `wotsc.txt` | test data and output of [rusty-kaspa's pull request 1201](https://github.com/kaspanet/rusty-kaspa/pull/1201); [BLAKE3-team/BLAKE3](https://github.com/BLAKE3-team/BLAKE3) | ISC, below; CC0 or Apache License 2.0 |
| `uov.txt` | output of [pqov/pqov](https://github.com/pqov/pqov) | CC0 or [Apache License 2.0](licenses/Apache-2.0.txt) |
| `blake2.txt` | [BLAKE2/BLAKE2](https://github.com/BLAKE2/BLAKE2), and output of Python | CC0 |
| `lamport.txt` | one case from [stx-labs/stacks-quantum](https://github.com/stx-labs/stacks-quantum) | that repository names none |
| `xmss.txt` | [randombit/botan](https://github.com/randombit/botan) | BSD-2-Clause, below |
| `frodo.txt` | [microsoft/PQCrypto-LWEKE](https://github.com/microsoft/PQCrypto-LWEKE) | MIT, below |
| `falcon.txt`, `ntru.txt`, `ntruprime.txt`, `hqc.txt` | known-answer files of the NIST submissions, as kept in [bcgit/bc-test-data](https://github.com/bcgit/bc-test-data) | that repository names none |

## Notices

### microsoft/PQCrypto-LWEKE

```
MIT License

Copyright (c) Microsoft Corporation. All rights reserved.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE
```

### solana-winternitz, starknet.js and noble-post-quantum

```
MIT License

Copyright (c) 2026 L0STE
Copyright (c) StarkWare Ltd.
Copyright (c) 2024 Paul Miller (https://paulmillr.com)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE
```

### rusty-kaspa and sntrup4591761

```
ISC License

Copyright (c) 2022-2024 Kaspa developers
Copyright (c) 2017 Company 0 LLC.

Permission to use, copy, modify, and distribute this software for any
purpose with or without fee is hereby granted, provided that the above
copyright notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
```

### Botan

```
Copyright (C) 1999-2026 The Botan Authors
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice,
   this list of conditions, and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright
   notice, this list of conditions, and the following disclaimer in the
   documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
POSSIBILITY OF SUCH DAMAGE.
```

### NIST ACVP-Server

The vectors are the work of the National Institute of Standards and
Technology. They were changed here in 2026, as described above.

```
NIST-developed software is provided by NIST as a public service. You may use,
copy, and distribute copies of the software in any medium, provided that you
keep intact this entire notice. You may improve, modify, and create
derivative works of the software or any portion of the software, and you may
copy and distribute such modifications or works. Modified works should carry
a notice stating that you changed the software and should note the date and
nature of any such change. Please explicitly acknowledge the National
Institute of Standards and Technology as the source of the software.

NIST-developed software is expressly provided "AS IS." NIST MAKES NO WARRANTY
OF ANY KIND, EXPRESS, IMPLIED, IN FACT, OR ARISING BY OPERATION OF LAW,
INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTY OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE, NON-INFRINGEMENT, AND DATA ACCURACY. NIST
NEITHER REPRESENTS NOR WARRANTS THAT THE OPERATION OF THE SOFTWARE WILL BE
UNINTERRUPTED OR ERROR-FREE, OR THAT ANY DEFECTS WILL BE CORRECTED. NIST DOES
NOT WARRANT OR MAKE ANY REPRESENTATIONS REGARDING THE USE OF THE SOFTWARE OR
THE RESULTS THEREOF, INCLUDING BUT NOT LIMITED TO THE CORRECTNESS, ACCURACY,
RELIABILITY, OR USEFULNESS OF THE SOFTWARE.

You are solely responsible for determining the appropriateness of using and
distributing the software and you assume all risks associated with its use,
including but not limited to the risks and costs of program errors,
compliance with applicable laws, damage to or loss of data, programs or
equipment, and the unavailability or interruption of operation. This software
is not intended to be used in any situation where a failure could cause risk
of injury or damage to property. The software developed by NIST employees is
not subject to copyright protection within the United States.
```
