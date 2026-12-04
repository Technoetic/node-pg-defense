# X-Wing known-answer vectors

`test-vectors.json` is a byte-for-byte copy of the authors' three Appendix C examples at tag `draft-connolly-cfrg-xwing-kem-11`, commit `984c2f7a93b8f8d8f8073ebb53f9f4ce50b5babd`. Its SHA-256 is `409efe197550b22985b4a0419418a0c5f2c2b193426c55bd998399ec8d3e614d`. [Pinned JSON](https://github.com/dconnolly/draft-connolly-cfrg-xwing-kem/blob/984c2f7a93b8f8d8f8073ebb53f9f4ce50b5babd/spec/test-vectors.json) · [Internet-Draft, revision 11](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11)

The offline check starts with each published 32-byte private seed, derives the 1,216-byte encapsulation key and compares it with `pk`. It decapsulates the published 1,120-byte `ct` and compares the combined 32-byte shared secret with `ss`. Deterministic encapsulation from `eseed` is outside the coverage of this check.

Copyright (c) 2026 IETF Trust and the persons identified as the document authors. All rights reserved. The upstream license and contribution terms are included alongside the vectors. [License](LICENSE.md) · [Contribution terms](CONTRIBUTING.md) · [IETF Trust legal provisions](https://trustee.ietf.org/license-info/)
