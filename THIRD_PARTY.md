# Third-party sources

The code and documents here are under the Apache License 2.0 (see
[LICENSE](LICENSE)), except for what this file lists.

## Code

| Files | Follow | Licence |
|---|---|---|
| `crates/falcon/src/{fpr,sign,keygen}.rs` | Falcon reference implementation, Thomas Pornin | MIT, in [LICENSE-falcon](crates/falcon/LICENSE-falcon) |
| `crates/frodo` | formats of [microsoft/PQCrypto-LWEKE](https://github.com/microsoft/PQCrypto-LWEKE) | MIT, below |
| `crates/hqc` | HQC reference implementation, as carried by [liboqs](https://github.com/open-quantum-safe/liboqs) | public domain |
| `crates/ntru` | [NTRU reference implementation](https://github.com/jschanck/ntru) | CC0 |
| `crates/ntruprime` | structure of the NTRU Prime reference implementation | public domain |
| `crates/mldsa` (`Decompose`) | [pq-crystals/dilithium](https://github.com/pq-crystals/dilithium) | CC0 |
| `crates/slhdsa` (tree hashing) | [sphincs/sphincsplus](https://github.com/sphincs/sphincsplus) | CC0 |
| `crates/xmss` | key formats of [XMSS/xmss-reference](https://github.com/XMSS/xmss-reference) | CC0 |

Everything else was written from the standards and specifications that each
file names at its top.

## Test vectors

All files in `vectors/` except `hashes.txt` were converted from the sources
below, by the scripts in `tools/`: mostly by taking a subset of the cases and
changing the file format.

| Files | Source | Licence |
|---|---|---|
| `mlkem.txt`, `mldsa.txt`, `slhdsa.txt`, part of `lms.txt` | [usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server) | NIST notice, below |
| `lms_rfc.txt`, part of `lms.txt` | RFC 8554 Appendix F and RFC 9858 Appendix A | [IETF Trust Legal Provisions](https://trustee.ietf.org/license-info) |
| `mlkem_wycheproof.txt`, `mldsa_wycheproof.txt` | [C2SP/wycheproof](https://github.com/C2SP/wycheproof) | [Apache License 2.0](LICENSE) |
| `xmssmt.txt` | output of [XMSS/xmss-reference](https://github.com/XMSS/xmss-reference) | CC0 |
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
