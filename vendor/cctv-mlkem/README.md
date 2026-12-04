# Public ML-KEM known-answer examples

These bundled fixtures exercise two operations on ML-KEM-512, ML-KEM-768 and ML-KEM-1024. Each corpus contributes one case per parameter set. All keys, seeds and output values are public test data.

## C2SP/CCTV expanded-key decapsulation

`intermediate.json` retains four hexadecimal values per file from the [pinned CCTV intermediate vectors](https://github.com/C2SP/CCTV/tree/b88c4b206254ac543df240097e0f1fcc6a664821/ML-KEM/intermediate). On 2026-12-04, node-pg-defense copied the values named `dk`, `c`, `K` and `H(ek)` verbatim into JSON. The verifier imports the expanded key, hashes its public key with SHA3-256 and decapsulates the published ciphertext. Both the public-key digest and shared secret must match the published values. CCTV released the vectors under [CC0 1.0](https://github.com/C2SP/CCTV/blob/b88c4b206254ac543df240097e0f1fcc6a664821/ML-KEM/README.md).

These intermediate files predate the final key generation rule. In each source file the published pair ρ and σ equals SHA3-512(d). Final FIPS 203 Algorithm 13 appends the parameter byte k to d before hashing. The CCTV checks therefore start with the expanded key. The separate Wycheproof cases below exercise final seed expansion. [Upstream discussion](https://github.com/C2SP/CCTV/issues/29) · [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203)

## Project Wycheproof seed key generation

`wycheproof-keygen.json` retains `tcId`, `seed` and `ek` from valid test case 1 in each [pinned Wycheproof corpus](https://github.com/C2SP/wycheproof/tree/c0cfeee0654850a5f407628a00381e6e685227cd/testvectors_v1). The upstream groups specify FIPS 203 version 1.0. On 2026-12-04, node-pg-defense extracted these fields and grouped the cases by parameter set. The verifier expands the 64-byte seed and compares the entire exported encapsulation key with the upstream value. Copyright 2016–2026 The Wycheproof Authors. [Apache License 2.0](./LICENSE-WYCHEPROOF)

## Original file digests

SHA-256 of each complete upstream file before extraction, at the commits linked above.

| Source file | SHA-256 |
| --- | --- |
| CCTV `ML-KEM-512.txt` | `3cb7a5c2421d4ada68f61b9c26e6136a3436c320e0c016af7095dadb41217bf1` |
| CCTV `ML-KEM-768.txt` | `4cdeed48a917ec2825a49a03815c31692d51b4be0b6850a0abc56cb39bab1f84` |
| CCTV `ML-KEM-1024.txt` | `af15ceb9c7129a152e0a9d66caabe0567b566b949bacfe8349c6a3c4b46cb64a` |
| Wycheproof `mlkem_512_keygen_seed_test.json` | `877ae6f5550d0e802086e5812bdbd23c16afa31cd3bff9669cd9661d3fbf2d85` |
| Wycheproof `mlkem_768_keygen_seed_test.json` | `fde5abe284396f4cb3c4610b90d680f0b57782e94c3365c97aee59e24881ebe4` |
| Wycheproof `mlkem_1024_keygen_seed_test.json` | `cd9241bf5d65a78e005866ea2c660615c17f50caa9afc2b96fd1573cc65617b5` |
