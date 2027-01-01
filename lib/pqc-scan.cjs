'use strict';

// Deterministic, strictly linear-time O(N), content-free Post-Quantum Cryptography (PQC)
// static analyzer for Node.js + PostgreSQL services (Controls 39-69).
// Covers NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), SP 800-227,
// IR 8547 Final, IETF RFC 9814/9846/9881/9882/9909/9935/9954/9964/10024/10042/10073/10082,
// NSA PP-26-4956 (CNSA 2.0), KEM binding (ePrint 2023/1933), BUFF (ePrint 2020/1525),
// Reverse-Bleichenbacher (ePrint 2026/2414), OpenSSL 3.5 FIPS #5586, PostgreSQL 18/19 TOAST/B-tree/pgcrypto/ssl_groups,
// AWS KMS ML-KEM, OpenSSH 10.x PQ KEX/host keys, and Korea NIS/KpqC.
// Controls 57-61 (v0.18.0): backup/WAL PQ wrapping, ML-DSA signed releases, PQ QUIC/DoH/DoT/DoQ,
// PQ VPN/IPsec (RFC 7296 IKEv2), KpqC identifiers and HNDL inventory (RFC 9000 QUIC, RFC 8484 DoH,
// RFC 7858 DoT, RFC 9250 DoQ).
// Controls 62-66 (v0.20.0): TLS session-resumption binding and PSK PQ protection
// (CVE-2026-143947), TLS 1.3 ML-DSA handshake authentication, ECH + PQ, formal
// verification evidence grades, HQC/FN-DSA identifier watchlist.
// Controls 67-68 (v0.21.0): ML-KEM decapsulation side-channel / failure-oracle
// evidence (wolfSSL CVE-2026-10097 / CVE-2026-6330, KyberSlash, Clangover) and
// PQ DNSSEC zone-signing / validation policy (ML-DSA-44, IANA algorithm 18).
// Control 69 (v0.22.0): Merkle Tree Certificates / PLANTS proof verification
// policy (draft-ietf-plants-merkle-tree-certs, still a WG draft).
// Controls 72-73 (v0.23.0): ML-KEM recipient public-key directory authentication, key-pair
// consistency proof (CVE-2026-75525 / CVE-2026-115408), Composite ML-KEM / Pure ML-KEM TLS /
// PQ-JWE / OpenPGP RFC 9980 boundaries; and ML-DSA hedged signing / fault-injection
// (ePrint 2025/904, CVE-2026-3503), side-channel / repeated-hint validation
// (ePrint 2025/276, 2025/1629, CVE-2026-22705, CVE-2026-24850) and secret-key wiping (CVE-2026-144703).
// Never echoes raw source lines, secrets, keys, URIs, or user literals into findings.

const { isAboutText, parse, isParseLimit, tokensForReview } = require('./js-parse.cjs');
const { stripInvisibleUnicode } = require('./unicode.cjs');
const { isQuicOrDnsTransport, stripJsCommentsLinear } = require('./js-scan.cjs');
const { stripConfigComment } = require('./config-scan.cjs');
const { extractSqlStatements, findCopyDataBlocks, matchDollarTag } = require('./sql-scan.cjs');

const DETAIL_39 = 'PQC 하이브리드 TLS 1.3 키 교환 또는 그룹 설정 표식';
const DETAIL_40 = 'SCRAM 채널 바인딩·PQC 인증서 또는 DB 프록시 경계 표식';
const DETAIL_41 = '애플리케이션 계층 KEM·하이브리드 컴바이너 또는 시드 처리 표식';
const DETAIL_42 = '저장 데이터 봉투 암호화·pgcrypto 배제 또는 TOAST·B-tree 표식';
const DETAIL_43 = 'PQC 전자서명·PQ-JWT 또는 쿠키·헤더 크기 경계 표식';
const DETAIL_44 = 'KMS·Vault·HSM 키 수명주기 또는 암묵적 거부 경계 표식';
const DETAIL_45 = 'PQC 동기 연산·스레드 풀 또는 DEK 캐시 격리 표식';
const DETAIL_47 = '하이브리드 KEM 컴바이너·컴바이너 입력 바인딩 또는 상태 서명(HSS/XMSS) 표식';
const DETAIL_49 = 'PQC 신뢰 앵커·경로 판정 또는 그룹 핀·증명 표식';
const DETAIL_46 = 'FIPS 140-3 모듈 경계·ACVP·CBOM 또는 국내외 전환 민첩성 표식';
const DETAIL_50 = 'CNSA 2.0 최상위 파라미터셋 또는 고가치 경계 표식';
const DETAIL_51 = '복합 ML-DSA X.509 식별자 또는 복합 인증서 표식';
const DETAIL_52 = 'HPKE-ML-KEM 키 스케줄 또는 KEM 식별자 표식';
const DETAIL_53 = 'PQ SSH 키 교환·호스트키 또는 약한 암호 경고 표식';
const DETAIL_54 = 'PQC 키 폐기·재사용 또는 고전 폴백 허용 표식';
const DETAIL_55 = 'SLH-DSA 192/256 파라미터셋 또는 대형 서명 표식';
const DETAIL_56 = 'PQC 키·서명 바인딩, 공개 PEM DoS 또는 폐기 TLS·패딩 표식';
const DETAIL_57 = '백업·WAL 아카이브 PQ 래핑 또는 고전 암호화 표식';
const DETAIL_58 = '릴리스 아티팩트 서명 검증 또는 미서명 아티팩트 표식';
const DETAIL_59 = 'QUIC·DoH·DoT·DoQ PQC KEM 또는 고전 TLS 전용 표식';
const DETAIL_60 = 'VPN·IPsec PQC KEM 또는 고전 DH·ECDH 전용 표식';
const DETAIL_61 = 'KpqC 식별자 매핑 또는 HNDL 장기 보존 인벤토리 표식';
const DETAIL_62 = 'TLS 세션 재개·PSK·0-RTT 바인딩 또는 PQ 보호 표식';
const DETAIL_63 = 'TLS 핸드셰이크 서명 알고리즘 협상 또는 ML-DSA 인증 표식';
const DETAIL_64 = 'ECH 설정·HPKE KEM 또는 평문 SNI 폴백 표식';
const DETAIL_65 = '형식 검증 주장·스펙·신뢰 기반 또는 미완성 증명 표식';
const DETAIL_66 = 'HQC·FN-DSA 식별자 등록 또는 운영 활성화 표식';
const DETAIL_67 = 'ML-KEM 역캡슐화 상수 시간·암묵적 거부 또는 실패 오라클 표식';
const DETAIL_68 = 'DNSSEC 검증 정책·ML-DSA 존 서명 또는 다운그레이드 표식';
const DETAIL_69 = 'MTC inclusion proof·cosigner·landmark 또는 standalone fallback 표식';
const DETAIL_72 = 'ML-KEM 수신자 공개키 인증·키쌍 일치 또는 복합 KEM·PQ-JWE 표식';
const DETAIL_73 = 'ML-DSA Hedged 서명·결함 주입·사이드채널 또는 비밀키 제로화 표식';
const DETAIL_36 = '전송 TLS 비활성화 또는 인증서 검증 우회 표식';

// Controls 72-73 (v0.23.0) bounded linear-time patterns.
const KEM_DIR_UPLOAD_RE =
  /\b(?:recipient(?:Public)?Key|mlkemPublicKey|encapsulationKey|staffCryptoKey|kemDirectory)\b.{0,120}\b(?:req|request)\.(?:body|query|params)\b|\b(?:req|request)\.(?:body|query|params)\.(?:recipient(?:Public)?Key|mlkemPublicKey|encapsulationKey|staffCryptoKey|kemPublicKey)\b|\b(?:upsert|insert|register|set)(?:Recipient|Mlkem|Kem)(?:Public)?Key\b/i;
const KEM_DIR_AUTH_GUARD_RE =
  /\b(?:verifyKeyDirectoryEntry|wrapTenantDekForDirectoryEntry|signKeyDirectoryEntry|verifyDirectorySignature|directorySig|verifyPqAsync|publicKeyFingerprint)\b/i;
const KEM_KEYPAIR_LOOKUP_RE =
  /\b(?:FindMLKEM\w*|lookup(?:Mlkem|Kem)PublicKey|getRecipientMlkemKey|findMlkemKeyPair)\b/i;
const KEM_KEYPAIR_CHECK_RE =
  /\b(?:verifyKeyPairConsistency|createPublicKey\s*\(\s*\w+\s*\)|timingSafeEqual|publicKeySha256|publicKeyFingerprint)\b/i;
const PQ_JWE_COMPOSITE_DRAFT_RE =
  /\b(?:draft-ietf-lamps-pq-composite-kem|draft-ietf-jose-hpke-pq-pqt|draft-ietf-jose-pq-composite-sigs|draft-ietf-cose-pqc-kem|draft-ietf-tls-mlkem|MLKEM768-X25519-Composite|HPKE-ML-KEM-768-A256GCM|PQ-JWE)\b/i;
const DRAFT_STATUS_NOTE_RE = /\b(?:draftStatus|experimentalDraft|watchlist|notStandardized|rfcQueue)\b/i;
const MLDSA_EXPLICIT_DETERMINISTIC_RE =
  /\b(?:mlDsaDeterministic\s*:\s*true|MLDSA_DETERMINISTIC)\b/i;
const MLDSA_GENERIC_DETERMINISTIC_RE =
  /\b(?:deterministic\s*:\s*true|hedged\s*:\s*false)\b/i;
const MLDSA_SIGN_CONTEXT_RE =
  /\b(?:ml-?dsa|slh-?dsa|dilithium|crypto\.sign|signAsync|signPq|mldsaPriv|mldsaKey|pqcSign)\b/i;
const MLDSA_FAULT_GUARD_RE =
  /\b(?:verifyAfterSign|signThenVerify|faultInjectionGuard|hsmFaultProtected)\b/i;
const MLDSA_HINT_SKIP_RE =
  /\b(?:skipHintCheck|allowDuplicateHints|disableHintValidation|uncheckedHints)\s*:\s*true\b/i;
const PURE_JS_MLDSA_PKG_RE =
  /(?:@noble\/post-quantum\/ml-dsa|\bdilithium-crystals-js\b|\bml-dsa-js\b|\bsphincs-js\b)/i;
const PQC_SECRET_EXPORT_RE =
  /\.export\s*\(\s*\{[^}\r\n]{0,160}\b(?:type\s*:\s*['"]pkcs8['"]|format\s*:\s*['"]raw-seed['"])|\braw-seed\b/i;
// ePrint 2025/214 (TCHES 2025, rejected-signature challenges): a rejection-sampling loop whose
// iteration count or early exit depends on the freshly sampled challenge leaks the secret key
// through timing. Custom or pure-JS sampling needs constant-time evidence or native delegation.
const MLDSA_REJECTION_SAMPLING_RE =
  /\b(?:rejectionSampl\w*|rejection_sample\w*|rejSampl\w*|sampleGamma\w*|challengeFromRejection|rej_uniform\w*|polyRejNTTPoly\w*|sampleInBall|RejNTTPoly)\b/i;
const MLDSA_CONSTANT_TIME_EVIDENCE_RE =
  /\b(?:dudect|ct-?verif|cryptoverif|constantTime\w*|constant_time_\w+|timingSafeEqual|ct_eq|isConstantTime)\b/i;
// v0.25.0 CT-KAT (ePrint 2026/1418): PASS is not proof of constant time; default-deny to
// needs-analysis unless structured evidence carries one of the nine taxonomy grades.
const CT_KAT_TAXONOMY = Object.freeze([
  'robust',
  'accepted-variable-time',
  'varlat-secret-risk',
  'build-sensitive',
  'needs-analysis',
  'unavailable',
  'inconclusive',
  'tool-error',
  'static-only',
]);
const CT_KAT_TOOLS = Object.freeze(['dudect', 'ct-verif', 'valgrind-memcheck', 'ct-matrix', 'asm-scan']);
const CT_KAT_WORST_FIRST = Object.freeze([
  'varlat-secret-risk',
  'tool-error',
  'build-sensitive',
  'inconclusive',
  'needs-analysis',
  'unavailable',
  'static-only',
  'accepted-variable-time',
  'robust',
]);
const MLDSA_STRUCTURED_CT_EVIDENCE_RE =
  /\bctEvidence\b|\b(?:tool|source)\s*:\s*['"](?:dudect|ct-verif|valgrind-memcheck|ct-matrix|asm-scan)['"][\s\S]{0,200}?\b(?:grade|verdict)\s*:\s*['"](?:robust|accepted-variable-time|varlat-secret-risk|build-sensitive|needs-analysis|unavailable|inconclusive|tool-error|static-only)['"]|\b(?:grade|verdict)\s*:\s*['"](?:robust|accepted-variable-time|varlat-secret-risk|build-sensitive|needs-analysis|unavailable|inconclusive|tool-error|static-only)['"][\s\S]{0,200}?\b(?:tool|source)\s*:\s*['"](?:dudect|ct-verif)['"]/i;
// ePrint 2025/181: NTT twiddle-factor blinding, CRT-based blinding and fault detection are the
// three countermeasure axes that a non-native ML-KEM implementation must evidence.
const BLINDING_AXIS_MARKERS = Object.freeze({
  'ntt-blinding': /\b(?:ntt[-_]?blinding|nttBlinding|twiddle[-_]?blind|blind(?:ed)?Twiddle|twiddleFactor\w*Blind\w*)\b/i,
  'crt-blinding': /\b(?:crt[-_]?blinding|crtBlinding|blind(?:ed)?Modulus|modularBlinding)\b/i,
  'fault-detection': /\b(?:fault[-_]?detect(?:ion|ed)?|faultDetection|faultInjectionGuard|verifyAfterSign|signThenVerify|doubleCheckSign)\b/i,
});
// v0.27.0: Fisher-Yates polynomial shuffling is a secondary mitigation, NOT a fourth blinding
// axis. ePrint 2025/1956 (Shuffled Kyber CCA) recovers keys from shuffled ML-KEM implementations
// (97.98% success, mean 10+354x3 queries), so a shuffle marker alone never satisfies an axis.
const SHUFFLE_MARKER_RE =
  /\b(?:shuffl(?:e|ed|ing)|shuffleOnly|shuffle[-_]?only|fisher[-_\s]?yates|randomiz\w*Index|shuffledPolynomial)\b/i;
// v0.27.0: ePrint 2024/1522 (Mind the Faulty Keccak) loop-abort faults on Keccak/SHAKE break
// every phase of ML-KEM and ML-DSA. A software Keccak implementation needs an integrity marker.
const KECCAK_INTEGRITY_MARKER_RE =
  /\b(?:keccak[-_]?integrity|keccakIntegrity|doubleHashCheck|loopCountGuard|loopAbortGuard|keccakFaultGuard)\b/i;
const KECCAK_SOFTWARE_IMPL_RE =
  /\b(?:keccakF?[-_]?1600|keccakP1600|[Kk]eccak-f\[1600\]|keccakPermutation|keccakSponge|SHAKE128|SHAKE256)\b/;
const NON_NATIVE_MLKEM_IMPL_RE =
  /@noble\/post-quantum(?:\/ml-kem)?|\bliboqs\b|\boqs-provider\b|\bWebAssembly\.instantiate\b|\bmlkem-wasm\b|\bmlkem-native\b/i;
const MSG_CT_NEEDS_ANALYSIS =
  'Constant-time evidence is claimed without a structured CT-KAT grade. CT-KAT (ePrint 2026/1418) does not count a plain PASS as proof, so the grade is needs-analysis. Record ctEvidence[] with tool, grade, engine/buildFlags and evidencePath; docs/pqc-verification.md lists the values (control 73).';
const MSG_BLINDING_NEEDS_ANALYSIS =
  'Non-native ML-KEM implementation detected without ntt-blinding, crt-blinding or fault-detection evidence (ePrint 2025/181); default-deny grade is needs-analysis. Use native node:crypto (OpenSSL 3.5+ owns these countermeasures) or document all three axes for the implementation (controls 41/67).';
const MSG_SHUFFLE_ONLY =
  'Fisher-Yates shuffling is a secondary mitigation, not a complete CCA side-channel countermeasure: shuffled Kyber still leaked its key (ePrint 2025/1956, 97.98% key recovery). Add NTT/CRT blinding, fault detection and structured CT-KAT evidence (controls 41/67).';
const MSG_KECCAK_FAULT =
  'Application-implemented Keccak/SHAKE loop detected without a keccak-integrity marker; loop-abort faults in Keccak break all ML-KEM/ML-DSA phases (ePrint 2024/1522). Use native node:crypto/OpenSSL, or add doubleHashCheck/loopCountGuard checks and record keccak-integrity evidence (controls 67/73).';
const MSG_STANDALONE_MLKEM_GROUP =
  'Standalone ML-KEM TLS group configured without an RFC 10024 hybrid group. It is a single point of failure: if ML-KEM breaks, confidentiality and Finished authentication fail (ePrint 2026/1147). Use X25519MLKEM768:SecP256r1MLKEM768 and remove standalone MLKEM512/768/1024.';
const MSG_ENABLE_CHANNEL_BINDING_DEPRECATED =
  'Deprecated node-postgres enableChannelBinding option detected; without channel_binding: "require" it is only prefer/opt-in, not enforcement (brianc/node-postgres#3746, open as of 2026-12-10). Review libpq channel_binding (require) support and SCRAM-SHA-256-PLUS (CVE-2026-54291 class).';
const MSG_CHANNEL_BINDING_NO_SSL =
  'channel_binding=require is combined with ssl disabled or a plaintext-retry sslmode (disable/allow/prefer); channel binding needs TLS, so without TLS the requirement fails silently (brianc/node-postgres#3746). Use TLS 1.3 with sslmode=verify-full / ssl: { rejectUnauthorized: true }.';
const MSG_REQUIRE_AUTH_WEAK =
  'require_auth allowlist permits password or md5 (or blocks scram-sha-256); libpq semantics require channel_binding=require to imply require_auth=scram-sha-256 so downgrade authentication methods are rejected at every authentication request (brianc/node-postgres#3746, open). Allow only scram-sha-256.';
const MSG_CHANNEL_BINDING_REQUIRE_AUTH =
  'channel_binding=require is set without require_auth=scram-sha-256; pair them (libpq semantics: require implies scram-sha-256 and unbound SCRAM or non-TLS SCRAM-SHA-256-PLUS is rejected — brianc/node-postgres#3746, open as of 2026-12-10).';
const MSG_PG_CHANNEL_BINDING_UNSUPPORTED =
  'channel_binding/require_auth options are passed to pg (node-postgres), where they are silently ignored (brianc/node-postgres#3746, open as of 2026-12-10). Use porsager/postgres (postgres.js), which supports channel_binding=require and require_auth=scram-sha-256, and verify SCRAM-SHA-256-PLUS.';
const MSG_SCRAM_MAX_OFF =
  'scramMaxIterations: 0 disables the cap on the SCRAM iteration count, so a malicious or misconfigured server can stall the event loop in PBKDF2 (brianc/node-postgres#3655 / #3677, default cap 100000, included in pg 8.21.0). Keep the default cap or a bounded value <= 100000.';
const MSG_SCRAM_MAX_HIGH =
  'scramMaxIterations is set above the 100000 default cap; a server-chosen SCRAM iteration count above 100000 can stall PBKDF2 on the event loop (brianc/node-postgres#3655 / #3677). Keep the default 100000.';
const MLDSA_NATIVE_DELEGATION_RE =
  /\b(?:node:crypto|require\s*\(\s*['"]crypto['"]\s*\)|crypto\.sign|signAsync|subtle\.sign|mldsa-native|liboqs|@aws-lc|aws-lc-rs|boringssl|libcrux|CIRCL|ml_dsa|mldsa_)\b/i;
const MSG_KEM_DIR_UNAUTH =
  'ML-KEM recipient public key is registered or updated from request input without signed directory verification (CVE-2026-75525 class); authenticate tenant public keys with an ML-DSA directory signature and bind tenantId/keyId/publicKeyFingerprint (control 72).';
const MSG_KEM_KEYPAIR_UNVERIFIED =
  'ML-KEM key-pair lookup does not verify public/private key consistency (CVE-2026-115408 class); confirm derived public key matches stored public key via timingSafeEqual before encapsulation/decapsulation (control 72).';
const MSG_DRAFT_COMPOSITE_KEM_JWE =
  'Draft Composite ML-KEM, Pure ML-KEM TLS, or PQ-JWE/Composite PQ-JWT profile referenced without explicit draft-status policy tracking (IETF drafts lamps-pq-composite-kem, tls-mlkem, jose-hpke-pq-pqt, jose-pq-composite-sigs). Document draft status and isolate from finalized baselines (control 72).';
const MSG_MLDSA_DETERMINISTIC =
  'Deterministic ML-DSA signing (deterministic: true / hedged: false) enabled without a fault-injection countermeasure; single-fault DFA recovers secret keys in deterministic mode (ePrint 2025/904, CVE-2026-3503). Keep FIPS 204 hedged signing enabled and apply sign-then-verify (control 73).';
const MSG_MLDSA_HINT_SKIP =
  'ML-DSA hint-index validation is disabled; accepting repeated or malformed hint indices breaks FIPS 204 signature verification soundness (CVE-2026-24850 class, control 73).';
const MSG_PURE_JS_MLDSA =
  'Pure-JS ML-DSA / Dilithium package detected; side-channel leakage on rejection sampling and decomposition (ePrint 2025/276, 2025/1629, 2025/214, CVE-2026-22705) requires native Node.js 24.8+/26 node:crypto or constant-time verified C/Rust bindings with dudect evidence (control 73).';
const MSG_MLDSA_REJECTION_TIMING =
  'ML-DSA rejection sampling is implemented in application code without constant-time evidence or native delegation; the timing of rejected signatures leaks the secret key (ePrint 2025/214, TCHES 2025). Use native node:crypto ML-DSA (Node 24.8+/26) or a constant-time verified binding (control 73).';
const MSG_PQC_SECRET_NO_WIPE =
  'Exported PQC private key or raw-seed buffer detected without Buffer.fill(0) zeroization in finally (CVE-2026-144703 class); wipe exported secret buffers immediately after use (control 73).';

// v0.33.0 bounded linear-time PQC rules: RFC 9864 polymorphic EdDSA on PQ-JWT/AKP paths (control 43),
// NIST SP 800-232 Ascon lightweight-boundary awareness (control 46), and KEMTLS experimental draft
// watchlist (control 66, ePrint 2020/534).
const RFC9864_PQ_CONTEXT_RE =
  /\b(?:ML-DSA-(?:44|65|87)|signPqJwt|verifyPqJwt|exportAkpJwk)\b|\bkty\s{0,16}:\s{0,16}['"]AKP['"]/i;
const RFC9864_POLYMORPHIC_EDDSA_RE =
  /\balg(?:orithms?)?\s{0,16}:\s{0,16}(?:\[\s{0,16}[^\]]{0,120})?['"]EdDSA['"]/;
const SP800232_ASCON_CONFIG_RE =
  /(?:['"`]|algorithm\s{0,16}[:=]|cipher\s{0,16}[:=]|hash\s{0,16}[:=]|aead\s{0,16}[:=])[^\r\n]{0,40}\b(?:ascon-aead128|ascon-hash256|ascon-xof128|ascon-cxof128)\b/i;
const SP800232_BOUNDARY_NOTE_RE =
  /\b(?:sp800-232|SP 800-232|lightweightBoundary|iotConstrained|asconProfile)\b/i;
const KEMTLS_EXPERIMENTAL_RE = /\b(?:KEMTLS|kemtls-pdk|draft-celi-wiggers-tls-authkem)\b/;
const KEMTLS_WATCHLIST_GUARD_RE =
  /\b(?:watchlist|experimentalDraft|researchOnly|notStandardized|rfcQueue)\b/i;
const MSG_RFC9864_POLYMORPHIC_ALG =
  'Polymorphic JOSE/COSE algorithm "EdDSA" is configured on a PQ-JWT/AKP path; RFC 9864 requires fully-specified identifiers (e.g. ML-DSA-65 or Ed25519) so verifiers cannot confuse curves or downgrade signatures.';
const MSG_SP800232_ASCON =
  'NIST SP 800-232 Ascon identifier detected without a lightweight-boundary note; Ascon-AEAD128 uses a 128-bit key for constrained devices, whereas PostgreSQL server workloads should keep AES-256-GCM / SHA-384 for 256-bit Grover margin.';
const MSG_KEMTLS_EXPERIMENTAL =
  'Experimental KEMTLS / auth-KEM TLS handshake profile referenced without a watchlist/draft marker; KEMTLS (ePrint 2020/534) is not yet a finalized IETF RFC for PostgreSQL or Node.js TLS 1.3 and must stay isolated from production baselines.';

// v0.35.0 bounded linear-time PQC rules (2026-12-30 USG Follow-Up Joint Statement on Quantum-Resilient Cryptography).
const USG_IMMEDIATE_DSA_RE =
  /\bgenerateKeyPair(?:Sync)?\s{0,16}\(\s{0,16}['"]dsa['"]|\b(?:DSA_SIGN|SHA1WithDSA)\b|\b(?:dsaWithSHA|id-dsa-with-sha)(?:1|224|256|384|512)?\b/;
const USG_PAIRING_CURVE_RE = /\b(?:BN254|alt_bn128|BLS12[-_]381)\b/i;
const USG_ZK_CONTEXT_RE = /\b(?:zk_?proof|zero_?knowledge|zk_?snark|zk_?stark|groth16|plonk|halo2)/i;
const USG_IKE_DEPRECATED_DH_RE =
  /\b(?:modp1024s160|modp2048s224|modp2048s256|dh(?:22|23|24))\b|\bgroup\s{1,8}(?:22|23|24)\b/i;
const USG_TRUST_ANCHOR_CTX_RE = /\b(?:rootCa|trustAnchor|caCert|selfSigned|signingCa|certificateAuthority)\b/i;
const USG_RAPID_TRANSITION_KEY_RE =
  /\bnamedCurve\s{0,16}:\s{0,16}['"](?:P-256|prime256v1|secp256r1)['"]|\bgenerateKeyPair(?:Sync)?\s{0,16}\(\s{0,16}['"]ed25519['"]/;
const USG_PQC_SIGN_PRESENT_RE = /\b(?:ml-?dsa|slh-?dsa|MLDSA(?:65|87)|composite)\b/i;
const MSG_USG_DSA_IMMEDIATE =
  'Legacy DSA algorithm configured; the 2026-12-30 USG PQC Joint Statement classifies DSA for immediate mitigation. Replace with ML-DSA-65/87 (FIPS 204) or composite MLDSA65-ECDSA-P384.';
const MSG_USG_PAIRING_CURVE =
  'Pairing-friendly curve (BN254 / BLS12-381) detected; the 2026-12-30 USG PQC Joint Statement flags deprecated pairing curves for immediate mitigation on classical authentication/key-exchange paths.';
const MSG_USG_IKE_DH_DEPRECATED =
  'Deprecated RFC 5114 IKE DH group (22/23/24) configured; the 2026-12-30 USG PQC Joint Statement mandates immediate mitigation. Migrate to RFC 9370 IKEv2 hybrid ML-KEM key exchange.';
const MSG_USG_RAPID_TRANSITION_ANCHOR =
  'Standalone classical P-256 or Ed25519 long-lived trust anchor detected without PQC hybrid/composite pairing; the 2026-12-30 USG PQC Joint Statement prioritizes rapid transition to ML-DSA / P-384 interim composites.';

// Control 56 bounded linear-time patterns (v0.17.0).
const RSA_PKCS1_PADDING_RE = /\bRSA_PKCS1_PADDING\b/;
const ENCRYPTED_PEM_HEADER_RE = /(?:^|[^A-Za-z0-9_-]|\\n)Proc-Type:\s{0,8}4\s{0,8},\s{0,8}ENCRYPTED\b|(?:^|[^A-Za-z0-9_-]|\\n)DEK-Info:/i;
const PUBLIC_PEM_BLOCK_RE =
  /-----BEGIN\s+(?:(?:RSA|EC|DSA)\s+PUBLIC\s+KEY|PUBLIC\s+KEY|(?:X509\s+|X\.509\s+|TRUSTED\s+)?CERTIFICATE)-----/;
const PRIVATE_PEM_BLOCK_RE = /-----BEGIN\s+(?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED)\s+)?PRIVATE\s+KEY-----/;
const END_PEM_BLOCK_RE = /-----END\s+[A-Z0-9 ._-]{1,64}-----/;
const REGEX_LITERAL_STRIP_RE = /(^|[=(,:[!&|?;\s])\/(?:\\.|[^/\\\r\n]){1,200}\/[dgimsuvy]{0,8}/g;
const LEGACY_TLS_MIN_RE = /\bminVersion\s*:\s*['"`]TLSv1(?:\.1)?['"`]/;
const COMPOSITE_OR_VERIFY_FALLBACK_RE =
  /(?:\bawait\s{1,8})?(?:[A-Za-z_$][\w$]{0,31}\.){0,4}verify\w{0,32}\s{0,8}\([^;{}]{0,160}\)\s{0,8}\)?\s{0,24}\|\|\s{0,24}\(?\s{0,8}(?:\bawait\s{1,8})?(?:[A-Za-z_$][\w$]{0,31}\.){0,4}verify\w{0,32}\s{0,8}\(/g;
const MSG_RSA_PKCS1_PADDING =
  'Legacy RSA_PKCS1_PADDING detected; Reverse-Bleichenbacher (ePrint 2026/2414) recovers encrypted plaintexts/session keys in ~1,801 median queries — use RSA_PKCS1_OAEP_PADDING or migrate to ML-KEM (FIPS 203).';
const MSG_ENCRYPTED_PUBLIC_PEM =
  'Encrypted PEM header (Proc-Type: 4,ENCRYPTED / DEK-Info) near public key/certificate parsing can trigger OpenSSL PEM_def_callback stdin hang on Node.js < 22.24.0 / 24.24.0 / 26.15.0 (CVE-2026-143948); reject encrypted public PEM headers before crypto.createPublicKey/verify or prefer DER/JWK.';
const MSG_MTLS_RENEGOTIATION =
  'TLS server combines requestCert: true and rejectUnauthorized: false without minVersion: "TLSv1.3"; TLS 1.2 renegotiation on Node.js < 22.24.0 / 24.24.0 / 26.15.0 can leave socket.authorized true after switching to an untrusted cert (CVE-2026-143942).';
const MSG_LEGACY_TLS_RFC9846 =
  'TLSv1 / TLSv1.1 minVersion lets a client choose an outdated TLS version with known weaknesses; RFC 9846 (2026-07) prohibits both. Set minVersion to "TLSv1.3", or to "TLSv1.2" while some clients still need it.';
const MSG_COMPOSITE_OR_VERIFY =
  'Logical OR (||) between signature verifications on a composite/PQC path violates RFC 10073 / RFC 10082 strict AND verification; require BOTH component signatures to succeed and bind signer public key into context (BUFF, ePrint 2020/1525).';
const MSG_AST_STEP_LIMIT =
  'PQC AST walker hit its 200,000-node step budget before completing traversal; split the oversized file or audit uncovered sections manually (fail-fast bound disclosure).';

// Strictly bounded linear-time regular expressions.
const DRAFT_KYBER_GROUP_RE =
  /\b(?:X25519Kyber768Draft00|SecP256r1Kyber768Draft00|p256_kyber768|x25519_kyber768|Kyber(?:512|768|1024)(?:Draft\d{0,4})?)\b/i;
const HYBRID_MLKEM_GROUP_RE = /\b(?:X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024)\b/i;
const STANDALONE_MLKEM_GROUP_RE = /\b(?:ML-?KEM-?(?:512|768|1024)|MLKEM(?:512|768|1024))\b/i;
const MLKEM_GROUP_RE = /\b(?:X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|MLKEM(?:512|768|1024))\b/i;
// Group-list token helper: accepts both RFC 10024 hybrids and standalone ML-KEM names (incl. ML-KEM-768).
function hasMlkemGroupToken(value) {
  return typeof value === 'string' && (HYBRID_MLKEM_GROUP_RE.test(value) || STANDALONE_MLKEM_GROUP_RE.test(value));
}

// Standalone ML-KEM group configured with no hybrid group beside it (ePrint 2026/1147 SPOF).
function isStandaloneOnlyMlkemGroup(value) {
  return typeof value === 'string' && STANDALONE_MLKEM_GROUP_RE.test(value) && !HYBRID_MLKEM_GROUP_RE.test(value);
}
const TLS13_128_CIPHER_RE = /\bTLS_AES_128_(?:GCM|CCM)_SHA256\b/;
const DRAFT_PQC_ALG_RE =
  /\b(?:FN-DSA(?:-\d{3,4})?|Falcon(?:-\d{3,4})?|HQC(?:-\d{3})?|Dilithium[235]?|CRYSTALS-?(?:Kyber|Dilithium))\b|\bSPHINCS\+/i;
const THIRD_PARTY_PQC_PKG_RE = /@noble\/post-quantum|\b(?:oqs-provider|liboqs)\b/i;
const ML_DSA_ALG_RE = /\bml-dsa-(?:44|65|87)\b/i;
const SLH_DSA_ALG_RE = /\bslh-dsa-(?:sha2|shake)-(?:128|192|256)[sf]\b/i;
const ML_KEM_ALG_RE = /\bml-kem-(?:512|768|1024)\b/i;
const PQC_KEY_TYPE_RE = /\b(?:ml-kem-(?:512|768|1024)|ml-dsa-(?:44|65|87)|slh-dsa-(?:sha2|shake)-(?:128|192|256)[sf])\b/i;
const KEM_COMBINER_RE =
  /\b(?:X-Wing|combineSecrets|kemCombiner|kem_combiner|kmac256|XWing|SMAUG-T)\b/i;
const STATEFUL_HBS_RE = /\b(?:XMSS|xmssmt|XMSSMT|LMS|HSS|statefulHbs|hierarchicalSignature)\b/i;
const PKCS12_PBMAC1_RE = /\b(?:pbmac1|PBMAC1|pkcs12|createPkcs12|PFX)\b/i;
const CRL_SIGNATURE_RE = /\b(?:X509_CRL|crlDistributionPoints|crlDP|nextUpdate)\b|\bopenssl\s+crl\b/;
const PREHASH_ALGS = new Set(['sha256', 'sha-256', 'sha384', 'sha-384', 'sha512', 'sha-512', 'sha3-256', 'sha3-384', 'sha3-512', 'shake256']);
const FLAGGED_SYMMETRIC_RE = /^aes-(?:128|192|256)-cbc$|^aes-128-(?:gcm|ccm)$|^des-ede3/i;
const AEAD_CIPHER_RE = /^(?:aes-(?:128|192|256)-(?:gcm|ccm|gcm-siv)|chacha20-poly1305)$/i;
const GCM_SIV_ALG_RE = /^aes-(?:128|192|256)-gcm-siv$/i;
const DEFAULT_GROUP_TOKEN_RE = /(?:^|[:/,\s])DEFAULT(?:[:/,\s]|$)/i;
const URI_SSL_PARAM_RE = /[?&](?:sslmode|sslcert|sslkey|sslrootcert|ssl)=/i;
// libpq/node-postgres sslmode=prefer|allow (& libpq's sslnegotiation=postgres) retries without TLS:
// the first attempt is plaintext, so a server without TLS support leaves the hop classical-only.
const SSLMODE_RETRY_WINDOW_RE =
  /\bsslmode\s*=\s*['"]?allow\b|\bsslmode\s*=\s*['"]?prefer\b(?![\s\S]{0,120}?\bssln?egotiation\s*=\s*['"]?direct\b)/i;
// Object-literal form in JS/TS config (sslmode: 'prefer'); comments are stripped before this runs.
const SSLMODE_PROPERTY_RE =
  /\bsslmode\s*:\s*(?:['"]allow['"]|['"]prefer['"])(?![\s\S]{0,160}?sslnegotiation\s*:\s*['"]direct['"])/i;
// node-postgres reads only ssl.ca. An alias such as caFile/rootCa/sslrootcert next to PQC TLS
// options leaves the peer chain system-trusted without any error, so a classical-only CA slips in.
const WRAP_CA_ALIAS_RE =
  /\b(?:rootCa|caFile|caPath|sslrootcert|RootCA|rootCAs|trustedCAs)\b\s*[:,]=/;
const PG_SCHEME_RE = /postgres(?:ql)?:\/\//i;
const POOL_CTORS = new Set(['Pool', 'Client']);
const POOL_CTORS_CALL_RE = /\b(?:new\s+)?(?:[A-Za-z_$][\w$]*\.)?(?:Pool|Client)\s*\(/;
const MAX_AST_DEPTH = 12;

// Container image check for Cloud SQL Auth Proxy (PQC X25519MLKEM768 added in v2.15.2 / v1.37.6).
const CLOUD_SQL_PROXY_IMAGE_RE =
  /^\s{0,200}(?:FROM(?:\s{1,200}--\S{1,512}){0,16}\s{1,200}|(?:-\s{0,200})?image\s{0,200}:\s{0,200})['"]?(?:[\w.:-]{1,256}\/){0,64}cloud-sql-proxy:v?(\d{1,4})\.(\d{1,4})\.(\d{1,4})/i;
const PG_MAJOR_IMAGE_RE =
  /^\s{0,200}(?:FROM(?:\s{1,200}--\S{1,512}){0,16}\s{1,200}|(?:-\s{0,200})?image\s{0,200}:\s{0,200})['"]?(?:[\w.:-]{1,256}\/){0,64}postgres:(\d{1,4})\b/i;
const NODE_MAJOR_IMAGE_RE =
  /^\s{0,200}(?:FROM(?:\s{1,200}--\S{1,512}){0,16}\s{1,200}|(?:-\s{0,200})?image\s{0,200}:\s{0,200})['"]?(?:[\w.:-]{1,256}\/){0,64}node:(\d{1,4})\b/i;

// SQL PQC storage & pgcrypto rules (bounded quantifiers only).
const PGCRYPTO_EXT_RE = /\bCREATE\s+EXTENSION\s+(?:IF\s+NOT\s+EXISTS\s+)?"?pgcrypto"?\b/i;
const PGCRYPTO_FN_RE = /\b(?:pgp_(?:pub|sym)_(?:encrypt|decrypt)(?:_bytea)?|encrypt_iv|decrypt_iv)\s*\(/i;
const PQC_COL_NAME_RE =
  /^(?:kem_ciphertext|kem_ct|ml_kem_ct|wrapped_dek|encrypted_dek|ml_dsa_sig|slh_dsa_sig|pqc_sig|signature_bytes|pqc_signature|ciphertext|encrypted_payload|encrypted_data|pqc_public_key|ml_dsa_pub|ml_kem_pub)$/i;
const PQC_INDEX_COL_RE =
  /^(?:ml_dsa_sig|slh_dsa_sig|pqc_sig|signature_bytes|pqc_signature|signature|kem_ciphertext|kem_ct|ml_kem_ct|pqc_public_key|ml_dsa_pub|ml_kem_pub|slh_dsa_pub)$/i;
const PQC_HASH_SUFFIX_RE = /(?:_sha256|_sha384|_sha512|_hash|_digest|_fingerprint|_id|_blind_idx)$/i;
const CREATE_INDEX_COLS_RE =
  /\bCREATE\s+(?:UNIQUE\s+)?INDEX\b[^;(]{0,200}\(\s*([^)]{1,300})\)/i;
const TABLE_COL_LINE_RE =
  /^\s*"?([A-Za-z_][\w$]{0,63})"?\s+(BYTEA|TEXT|VARCHAR(?:\s*\(\s*\d{1,6}\s*\))?|CHARACTER\s+VARYING(?:\s*\(\s*\d{1,6}\s*\))?)\b(.*)$/i;

// Config line parsers (bounded).
const PG_CONF_KV_RE = /^([A-Za-z_][\w.]{0,128})[ \t]*(?:=[ \t]*)?(.*)$/s;
const NGINX_ECDH_RE = /^\s*(?:ssl_ecdh_curve|proxy_ssl_conf_command\s+Groups)\s+([^;]{1,512})/i;
const NGINX_CIPHERSUITES_RE =
  /^\s*(?:ssl_conf_command|proxy_ssl_conf_command)\s+Ciphersuites\s+([^;]{1,512})/i;
const NGINX_PROTOCOLS_RE = /^\s*(ssl_protocols|proxy_ssl_protocols)\s+([^;]{1,256})/i;
const NGINX_HEADER_BUF_RE = /^\s*large_client_header_buffers\s+(\d{1,4})\s+(\d{1,6})([kKmM])?/i;
// ssl-default-bind-* and ssl-default-server-* set the value for every bind or server line that has no value of its own;
// bind, server and default-server lines accept the same options (HAProxy 3.6 configuration manual, 3.1, 5.1 and 5.2).
const HAPROXY_DEFAULT_RE = /^ssl-default-(bind|server)-(curves|ciphersuites|options)\s+(.{1,4096})/i;
const HAPROXY_LINE_RE = /^(bind|server|server-template|default-server)\s+(.{1,4096})/i;
// Words before the options: the address on bind, the name and address on server, the prefix, count and name on server-template.
const HAPROXY_LEADING_WORDS = { bind: 1, server: 2, 'server-template': 3, 'default-server': 0 };
const ENVOY_MIN_TLS_RE = /^\s*tls_minimum_protocol_version\s*:\s*['"]?([A-Za-z0-9_.]{1,32})['"]?/i;
const ENVOY_ECDH_START_RE = /^\s*ecdh_curves\s*:\s*(.*)$/is;
const PGB_TLS_PROTO_RE = /^\s*(client|server)_tls_protocols\s*=\s*['"]?([^#'"\r\n]{1,128})['"]?/i;
const OPENSSL_FIPS_PROP_RE = /^\s*default_properties\s*=\s*['"]?[^#'"\r\n]{0,128}\bfips\s*=\s*yes\b/i;
const ALTER_STORAGE_EXT_RE = /\bALTER\s+COLUMN\s+"?([A-Za-z_][\w$]{0,63})"?\s+SET\s+STORAGE\s+EXTERNAL\b/gi;

function unquoteConf(raw) {
  const s = raw.trim().replace(/;$/, '').trim();
  if ((s.startsWith("'") && s.endsWith("'")) || (s.startsWith('"') && s.endsWith('"'))) {
    return s.slice(1, -1).trim();
  }
  return s;
}

const lineAt = (text, at) => text.slice(0, at).split('\n').length;

// The line of the first match in a text. A rule about the whole file points at line 1 without one.
function lineOfMatch(text, re) {
  const at = text.search(re);
  return at === -1 ? 1 : lineAt(text, at);
}

// A replacement of tls.checkServerIdentity is right when it hands on the answer of the built-in check. The
// ways to write that are listed here, and every other replacement is reported: (host, cert) => the call, or a
// body that begins with a return of the call or with const err = the call; if (err) return err. The name that
// is compared must not come from the certificate itself.
const IDENTITY_NAME_RE = /(\btls\s{0,8}\.\s{0,8})?checkServerIdentity(?!Next)(\s{0,8}\()?/g;
const IMPORTED_IDENTITY_RE = /checkServerIdentity\b[^{}()=;]{0,200}\}\s{0,8}(?:from\b|=\s{0,8}require\b)/y;
const BUILT_IN_ANSWER = String.raw`tls\s{0,8}\.\s{0,8}checkServerIdentity\s{0,8}\((?![^,()]{0,200}\b\2\b)[^,()]{1,200},\s{0,8}\2\s{0,8}(?:,\s{0,8})?\)`;
const OR_ELSE = String.raw`\|\||\?\?`;
const RIGHT_IDENTITY_RE = new RegExp(
  String.raw`checkServerIdentity\s{0,8}(?::\s{0,8}(?:function(?:\s{1,8}[\w$]{1,64})?\s{0,8})?)?` +
    String.raw`\(\s{0,8}([\w$]{1,64})(?:\s{0,8}:[^,(){}=;]{1,80}|\s{0,8}),` +
    String.raw`\s{0,8}([\w$]{1,64})(?:\s{0,8}:[^,(){}=;]{1,80}|\s{0,8})(?:,\s{0,8})?\)(?:\s{0,8}:[^(){}=;]{1,80}|\s{0,8})` +
    String.raw`(?:=>\s{0,80}${BUILT_IN_ANSWER}\s{0,80}(?:[;,)}\]]|${OR_ELSE}|$)` +
    String.raw`|(?:=>\s{0,8})?\{\s{0,200}(?:return\s{1,8}${BUILT_IN_ANSWER}\s{0,80}(?:[;}]|${OR_ELSE})` +
    String.raw`|(?:const|let|var)\s{1,8}([\w$]{1,64})(?:\s{0,8}:[^=;(){}]{1,80}|\s{0,8})=\s{0,8}${BUILT_IN_ANSWER}\s{0,200}(?:;\s{0,200})?` +
    String.raw`(?:if\s{0,8}\(\s{0,8}\3\s{0,8}\)\s{0,8}(?:\{\s{0,200})?(?:return|throw)\s{1,8}\3(?=\s{0,8}[;}]|[ \t]{0,8}[\r\n])` +
    String.raw`|return\s{1,8}\3\s{0,8}(?:[;}]|${OR_ELSE}))))`,
  'y',
);

// Where the first other replacement stands, or -1. A line that only imports the name is the last choice.
function ownIdentityCheckAt(code) {
  let imported = -1;
  for (const m of code.matchAll(IDENTITY_NAME_RE)) {
    if (m[1] && m[2]) continue; // a call of the built-in check
    const at = m.index + (m[1]?.length ?? 0);
    IMPORTED_IDENTITY_RE.lastIndex = at;
    RIGHT_IDENTITY_RE.lastIndex = at;
    if (IMPORTED_IDENTITY_RE.test(code)) imported = imported === -1 ? at : imported;
    else if (!RIGHT_IDENTITY_RE.test(code)) return at;
  }
  return imported;
}

// TLS 1.1 and older are weak today, with or without post-quantum groups.
const oldTlsMessage = (product, setting) => `${product} accepts TLS 1.1 or older (${setting}); require TLSv1.2 or later.`;
const OLD_TLS_RE = /^(?:SSLv[23]|TLSv1(?:[._][01])?)$/i;

// The versions that a PgBouncer list such as "all" or "secure, !tlsv1.2" allows.
const PGB_TLS_ALL = ['tlsv1.0', 'tlsv1.1', 'tlsv1.2', 'tlsv1.3'];
const PGB_TLS_NAMES = { all: PGB_TLS_ALL, legacy: PGB_TLS_ALL, tlsv1: PGB_TLS_ALL, secure: PGB_TLS_ALL.slice(2), default: PGB_TLS_ALL.slice(2) };
function pgbouncerTlsVersions(value) {
  const allowed = new Set();
  for (const word of value.toLowerCase().split(/[,:]/)) {
    const [, not, name] = /^\s*(!?)\s*(\S*)/.exec(word);
    const versions = Object.hasOwn(PGB_TLS_NAMES, name) ? PGB_TLS_NAMES[name] : [name];
    if (not && !allowed.size) PGB_TLS_ALL.forEach((v) => allowed.add(v));
    for (const v of versions) if (not) allowed.delete(v); else allowed.add(v);
  }
  return allowed;
}

function semverLt(a, b) {
  if (a[0] !== b[0]) return a[0] < b[0];
  if (a[1] !== b[1]) return a[1] < b[1];
  return a[2] < b[2];
}

function propKeyName(prop) {
  if (!prop || !prop.key) return null;
  if (!prop.computed && prop.key.type === 'Identifier') return prop.key.name;
  if (prop.key.type === 'Literal' && typeof prop.key.value === 'string') return prop.key.value;
  return null;
}

function memberPropName(node) {
  if (!node || node.type !== 'MemberExpression') return null;
  if (!node.computed && node.property.type === 'Identifier') return node.property.name;
  if (node.computed && node.property.type === 'Literal' && typeof node.property.value === 'string') {
    return node.property.value;
  }
  return null;
}

function fixedStringValue(node) {
  if (!node) return null;
  if (node.type === 'Literal' && typeof node.value === 'string') return node.value;
  if (node.type === 'TemplateLiteral' && node.expressions.length === 0 && node.quasis.length === 1) {
    return typeof node.quasis[0].value.cooked === 'string' ? node.quasis[0].value.cooked : null;
  }
  return null;
}

function inspectableString(node) {
  if (!node) return null;
  if (node.type === 'Literal' && typeof node.value === 'string') return node.value;
  if (node.type === 'TemplateLiteral') {
    return node.quasis.map((q) => q.value.cooked ?? q.value.raw).join('${expr}');
  }
  return null;
}

function parseJsSafe(cleanText) {
  for (const sourceType of ['module', 'script']) {
    try {
      return parse(cleanText, {
        ecmaVersion: 'latest',
        sourceType,
        locations: true,
        allowReturnOutsideFunction: true,
        allowHashBang: true,
      });
    } catch (err) {
      if (isParseLimit(err)) return null;
      if (!isAboutText(err)) throw err;
    }
  }
  return null;
}

function inspectPgConfigPqc(lines, base, add) {
  let sslMinVerLine = 0;
  let sslMinVerVal = '';
  let hasFipsHint = false;
  let sslGroupsLine = 0;
  let sslGroupsVal = '';
  let ecdhCurveLine = 0;
  let certMlDsaLine = 0;
  let scramLine = 0;
  let sslOnLine = 0;

  for (let i = 0; i < lines.length; i++) {
    const stripped = stripConfigComment(lines[i], false).trim();
    if (!stripped) continue;
    const line = i + 1;

    if (DRAFT_KYBER_GROUP_RE.test(stripped)) {
      add(
        '39',
        line,
        `${base} references a deprecated Kyber draft TLS group; migrate to finalized IETF RFC 10024 groups (X25519MLKEM768, SecP256r1MLKEM768, or SecP384r1MLKEM1024).`,
        DETAIL_39,
      );
    }

    const kv = PG_CONF_KV_RE.exec(stripped);
    if (!kv) continue;
    const key = kv[1].toLowerCase();
    const val = unquoteConf(kv[2]);

    if (key === 'ssl_ecdh_curve') {
      ecdhCurveLine = line;
      add(
        '39',
        line,
        `${base} sets ssl_ecdh_curve, the name PostgreSQL 17 and older use for ssl_groups; those versions take one curve, never a hybrid group. On PostgreSQL 18 or later replace it with ssl_groups and a hybrid group (X25519MLKEM768:SecP256r1MLKEM768); on 17 or older keep it until you upgrade.`,
        DETAIL_39,
      );
    } else if (key === 'ssl_groups') {
      sslGroupsLine = line;
      sslGroupsVal = val;
    } else if (key === 'ssl_min_protocol_version') {
      sslMinVerLine = line;
      sslMinVerVal = val.toLowerCase();
    } else if (key === 'ssl_tls13_ciphers') {
      if (TLS13_128_CIPHER_RE.test(val)) {
        add(
          '39',
          line,
          `${base} enables 128-bit TLS 1.3 cipher suite(s) in ssl_tls13_ciphers; prefer 256-bit suites (TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256) for post-quantum Grover security margin.`,
          DETAIL_39,
        );
      }
    } else if (key === 'ssl_cert_file' && /(?:ml-?dsa|ed25519)/i.test(val)) {
      certMlDsaLine = line;
    } else if (key === 'archive_command') {
      // Control 57 (v0.18.0): the WAL archive path is a long-term HNDL surface. A
      // classical-only openssl enc wrap is a finding; a command with no PQ/KMS wrapping
      // marker at all is a review finding (the wrapping algorithm, not key lifecycle,
      // which is control 44).
      if (BACKUP_CLASSICAL_WRAP_RE.test(val)) {
        add('57', line, MSG_BACKUP_CLASSICAL_WRAP, DETAIL_57);
      } else if (!BACKUP_PQ_WRAP_RE.test(val)) {
        add('57', line, `${base} archive_command has no ML-KEM hybrid wrapping marker; confirm the WAL archive path is wrapped with an ML-KEM hybrid envelope rather than classical-only encryption (control 57).`, DETAIL_57);
      }
    } else if (key === 'ssl' && /^(?:on|true|1)$/i.test(val)) {
      sslOnLine = line;
    } else if (key === 'password_encryption' && /scram-sha-256/i.test(val)) {
      scramLine = line;
    }
    if (/\bfips\b/i.test(val)) hasFipsHint = true;
  }

  // ssl_ecdh_curve is the same setting under its older name and has its own finding above.
  if (!sslGroupsLine && !ecdhCurveLine && (sslOnLine || sslMinVerLine)) {
    add(
      '39',
      sslOnLine || sslMinVerLine,
      `${base} enables TLS without ssl_groups; the PostgreSQL 18/19 default X25519:prime256v1 disables hybrid negotiation, whatever OpenSSL prefers. Set ssl_groups to an RFC 10024 hybrid group (X25519MLKEM768:SecP256r1MLKEM768). PostgreSQL 17 and earlier cannot negotiate hybrid groups.`,
      DETAIL_39,
    );
  }
  if (sslGroupsLine && !hasMlkemGroupToken(sslGroupsVal)) {
    add(
      '39',
      sslGroupsLine,
      `${base} configures classical-only ssl_groups without an RFC 10024 hybrid PQC group; prepend X25519MLKEM768:SecP256r1MLKEM768 (or SecP256r1MLKEM768 for strict FIPS mode).`,
      DETAIL_39,
    );
  } else if (sslGroupsLine && hasMlkemGroupToken(sslGroupsVal) && DEFAULT_GROUP_TOKEN_RE.test(sslGroupsVal)) {
    add(
      '39',
      sslGroupsLine,
      `${base} mixes the OpenSSL DEFAULT keyword into PQC ssl_groups; on OpenSSL 3.5.0-3.5.5 / 3.6.0-3.6.1, DEFAULT flattens preference tuples and can silently downgrade TLS 1.3 key exchange to classical groups (CVE-2026-2673). List explicit groups instead of DEFAULT.`,
      DETAIL_39,
    );
  }
  if (sslGroupsLine && isStandaloneOnlyMlkemGroup(sslGroupsVal)) {
    add('39', sslGroupsLine, `${base} ${MSG_STANDALONE_MLKEM_GROUP}`, DETAIL_39);
  }
  if (sslGroupsLine && hasMlkemGroupToken(sslGroupsVal) && sslMinVerLine && sslMinVerVal && sslMinVerVal !== 'tlsv1.3') {
    add(
      '39',
      sslMinVerLine,
      `${base} configures PQC hybrid ssl_groups while ssl_min_protocol_version allows pre-TLS 1.3; enforce ssl_min_protocol_version = 'TLSv1.3' to prevent classical downgrade.`,
      DETAIL_39,
    );
  }
  if (hasFipsHint && sslGroupsLine && /(?:^|[:/])X25519(?:[:/]|$)/i.test(sslGroupsVal)) {
    add(
      '46',
      sslGroupsLine,
      `${base} keeps standalone X25519 in ssl_groups alongside FIPS references; PostgreSQL documents removing plain X25519 in OpenSSL FIPS mode and using SecP256r1MLKEM768.`,
      DETAIL_46,
    );
  }
  if (certMlDsaLine && scramLine) {
    add(
      '40',
      certMlDsaLine,
      `${base} pairs an ML-DSA/Ed25519 server certificate path with SCRAM-SHA-256; verify RFC 5929 SCRAM-SHA-256-PLUS channel binding compatibility (CVE-2026-54291 class) or keep ECDSA P-384 cert + RFC 10024 hybrid KEX during transition.`,
      DETAIL_40,
    );
  }
}

// An nginx directive ends at ';' or '{', not at the line break: one directive can span several lines and one line can hold
// several. Returns each directive with the line it starts on.
function nginxDirectives(lines) {
  const directives = [];
  let text = '';
  let line = 0;
  const close = () => {
    if (text) directives.push({ text: text.trim(), line });
    text = '';
  };
  for (let i = 0; i < lines.length; i++) {
    for (const part of stripConfigComment(lines[i], false).split(/(?<=[;{}])/)) {
      if (!part.trim()) continue;
      // A directive this check reads starts anew even when the text before it was never closed (template tags, a missing ';').
      if (/^\s*(?:(?:proxy_)?ssl_|large_client_header_buffers\b)/i.test(part)) close();
      if (!text) line = i + 1;
      text += part + ' ';
      if (/[;{}]$/.test(part)) close();
    }
  }
  close();
  return directives;
}

function inspectNginxPqc(lines, add) {
  let hasPqcGroup = false;
  let preTls13Line = 0;
  let smallHeaderBufLine = 0;
  let hasLargeHeaderBuf = false;
  let hasPqJwtHint = false;

  for (let i = 0; i < lines.length; i++) {
    if (DRAFT_KYBER_GROUP_RE.test(stripConfigComment(lines[i], false))) {
      add(
        '39',
        i + 1,
        'Nginx configuration references a deprecated Kyber draft group; migrate to RFC 10024 groups (X25519MLKEM768:SecP256r1MLKEM768).',
        DETAIL_39,
      );
    }
  }
  for (const { text: stripped, line } of nginxDirectives(lines)) {
    const ecdh = NGINX_ECDH_RE.exec(stripped);
    // `auto` hands the choice to the OpenSSL library, so the file does not say which groups are offered.
    if (ecdh && !/^['"]?auto['"]?\s*$/i.test(ecdh[1])) {
      if (hasMlkemGroupToken(ecdh[1])) {
        hasPqcGroup = true;
        if (DEFAULT_GROUP_TOKEN_RE.test(ecdh[1])) {
          add(
            '39',
            line,
            'Nginx TLS group list mixes DEFAULT with PQC groups; on OpenSSL 3.5.0-3.5.5 / 3.6.0-3.6.1, DEFAULT flattens group tuples and can silently downgrade TLS 1.3 key exchange to classical groups (CVE-2026-2673). List explicit groups instead of DEFAULT.',
            DETAIL_39,
          );
        }
        if (isStandaloneOnlyMlkemGroup(ecdh[1])) {
          add('39', line, `Nginx ${MSG_STANDALONE_MLKEM_GROUP}`, DETAIL_39);
        }
      } else {
        add(
          '39',
          line,
          'Nginx TLS group list contains only classical curves without RFC 10024 hybrid PQC groups; put X25519MLKEM768 (SecP256r1MLKEM768 in FIPS mode) first in the list.',
          DETAIL_39,
        );
      }
    }
    const cs = NGINX_CIPHERSUITES_RE.exec(stripped);
    if (cs && TLS13_128_CIPHER_RE.test(cs[1])) {
      add(
        '39',
        line,
        'Nginx TLS 1.3 Ciphersuites includes 128-bit suite(s); prefer TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256 for post-quantum margin.',
        DETAIL_39,
      );
    }
    const proto = NGINX_PROTOCOLS_RE.exec(stripped);
    const versions = proto ? proto[2].trim().split(/\s+/) : [];
    if (versions.some((v) => OLD_TLS_RE.test(v))) add('36', line, oldTlsMessage('Nginx', proto[1].toLowerCase()), DETAIL_36);
    if (versions.some((v) => OLD_TLS_RE.test(v) || /^TLSv1\.2$/i.test(v))) preTls13Line = line;
    const hbuf = NGINX_HEADER_BUF_RE.exec(stripped);
    if (hbuf) {
      hasLargeHeaderBuf = true;
      const sizeNum = Number(hbuf[2]);
      const unit = (hbuf[3] || '').toLowerCase();
      const bytes = unit === 'm' ? sizeNum * 1024 * 1024 : unit === 'k' ? sizeNum * 1024 : sizeNum;
      if (bytes < 16 * 1024) smallHeaderBufLine = line;
    }
    if (/\b(?:ML-DSA|PQ-JWT|pq_jwt)\b/i.test(stripped)) hasPqJwtHint = true;
  }

  if (hasPqcGroup && preTls13Line) {
    add(
      '39',
      preTls13Line,
      'Nginx enables PQC hybrid groups while ssl_protocols/proxy_ssl_protocols still allow TLS 1.2 or older, where hybrid groups do not exist, so those connections stay classical. Allow only TLSv1.3; if some clients still need TLS 1.2, keep it for them for now and count that traffic as not protected.',
      DETAIL_39,
    );
  }
  if (smallHeaderBufLine) {
    add(
      '43',
      smallHeaderBufLine,
      'Nginx large_client_header_buffers is below 16k; RFC 9964 ML-DSA-65/87 Bearer PQ-JWT headers (~4.8-6.6 KB) can trigger HTTP 431 errors unless expanded to at least 4 16k.',
      DETAIL_43,
    );
  } else if (hasPqJwtHint && !hasLargeHeaderBuf) {
    add(
      '43',
      1,
      'Nginx configuration references PQ-JWT/ML-DSA without large_client_header_buffers; configure at least 4 16k for Bearer PQ-JWT headers.',
      DETAIL_43,
    );
  }
}

// The TLS options one HAProxy line sets, or null: { side, isDefault, curves, ciphersuites, minVer }.
function haproxyTlsOptions(stripped) {
  const byDefault = HAPROXY_DEFAULT_RE.exec(stripped);
  if (byDefault && byDefault[2].toLowerCase() !== 'options') {
    return { side: byDefault[1].toLowerCase(), isDefault: true, [byDefault[2].toLowerCase()]: byDefault[3] };
  }
  const own = byDefault ? null : HAPROXY_LINE_RE.exec(stripped);
  if (!byDefault && !own) return null;
  const keyword = own ? own[1].toLowerCase() : '';
  const words = (byDefault ? byDefault[3] : own[2]).split(/\s+/).slice(own ? HAPROXY_LEADING_WORDS[keyword] : 0);
  const valueOf = (name) => {
    const at = words.findIndex((word) => word.toLowerCase() === name);
    return at === -1 ? undefined : (words[at + 1] || '').replace(/^['"]|['"]$/g, '');
  };
  return {
    side: byDefault ? byDefault[1].toLowerCase() : keyword === 'bind' ? 'bind' : 'server',
    isDefault: Boolean(byDefault),
    curves: valueOf('curves'),
    ciphersuites: valueOf('ciphersuites'),
    // force-tlsv13 allows TLS 1.3 only, whatever ssl-default-bind-options says.
    minVer: words.some((word) => word.toLowerCase() === 'force-tlsv13') ? 'TLSv1.3' : valueOf('ssl-min-ver'),
  };
}

function inspectHaproxyPqc(lines, add) {
  const defaults = { bind: {}, server: {} };
  const ownSettings = [];

  for (let i = 0; i < lines.length; i++) {
    const stripped = stripConfigComment(lines[i], false).trim();
    if (!stripped) continue;
    const line = i + 1;

    if (DRAFT_KYBER_GROUP_RE.test(stripped)) {
      add(
        '39',
        line,
        'HAProxy configuration references a deprecated Kyber draft group; migrate to RFC 10024 groups (X25519MLKEM768:SecP256r1MLKEM768).',
        DETAIL_39,
      );
    }
    const tls = haproxyTlsOptions(stripped);
    if (!tls) continue;
    // A value taken from an environment variable ("$CURVES") says nothing about the groups.
    if (tls.curves && !tls.curves.includes('$')) {
      if (hasMlkemGroupToken(tls.curves)) {
        if (DEFAULT_GROUP_TOKEN_RE.test(tls.curves)) {
          add(
            '39',
            line,
            'HAProxy TLS curves list mixes DEFAULT with PQC groups; on OpenSSL 3.5.0-3.5.5 / 3.6.0-3.6.1, DEFAULT flattens group tuples and can silently downgrade TLS 1.3 key exchange to classical groups (CVE-2026-2673). List explicit groups instead of DEFAULT.',
            DETAIL_39,
          );
        }
        if (isStandaloneOnlyMlkemGroup(tls.curves)) {
          add('39', line, `HAProxy ${MSG_STANDALONE_MLKEM_GROUP}`, DETAIL_39);
        }
      } else {
        add(
          '39',
          line,
          'HAProxy TLS curves list omits RFC 10024 hybrid PQC groups; put X25519MLKEM768 (SecP256r1MLKEM768 in FIPS mode) first in the list.',
          DETAIL_39,
        );
      }
    }
    if (tls.ciphersuites && TLS13_128_CIPHER_RE.test(tls.ciphersuites)) {
      add(
        '39',
        line,
        'HAProxy TLS 1.3 ciphersuites includes 128-bit suite(s); prefer TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256.',
        DETAIL_39,
      );
    }
    if (OLD_TLS_RE.test(tls.minVer)) add('36', line, oldTlsMessage('HAProxy', 'ssl-min-ver'), DETAIL_36);
    const settings = {};
    if (tls.curves) settings.curves = tls.curves;
    if (tls.minVer) Object.assign(settings, { minVer: tls.minVer, minVerLine: line });
    if (tls.isDefault) Object.assign(defaults[tls.side], settings);
    else if (tls.curves || tls.minVer) ownSettings.push({ side: tls.side, settings });
  }
  // A hybrid default on either side counts for the minimum version of both, so a proxy with one classical leg is still reported.
  const hybridByDefault = hasMlkemGroupToken(defaults.bind.curves) || hasMlkemGroupToken(defaults.server.curves);
  const checkMinVersion = ({ minVer, minVerLine }, isHybrid) => {
    if (!isHybrid || !minVer || minVer.toLowerCase() === 'tlsv1.3') return;
    add(
      '39',
      minVerLine,
      'HAProxy enables PQC hybrid curves while ssl-min-ver allows TLS 1.2 or older, where hybrid groups do not exist, so those connections stay classical. Set ssl-min-ver TLSv1.3; if some clients still need TLS 1.2, keep it for them for now and count that traffic as not protected.',
      DETAIL_39,
    );
  };
  checkMinVersion(defaults.bind, hybridByDefault);
  checkMinVersion(defaults.server, hybridByDefault);
  // A bind or server line keeps the default for every option it does not set itself.
  for (const { side, settings } of ownSettings) {
    checkMinVersion(
      { ...defaults[side], ...settings },
      settings.curves ? hasMlkemGroupToken(settings.curves) : hybridByDefault,
    );
  }
}

function inspectEnvoyPqc(lines, add) {
  let inEcdhList = false;
  let ecdhLine = 0;
  let ecdhIndent = 0;
  let sawMlKem = false;
  let sawStandalone = false;
  let sawHybrid = false;
  let sawAnyCurve = false;
  let anyMlKem = false;
  let preTls13Line = 0;

  function flushEcdh() {
    if (ecdhLine && sawAnyCurve && !sawMlKem) {
      add(
        '39',
        ecdhLine,
        'Envoy ecdh_curves omits RFC 10024 hybrid PQC groups (X25519MLKEM768 / SecP256r1MLKEM768).',
        DETAIL_39,
      );
    } else if (ecdhLine && sawAnyCurve && sawStandalone && !sawHybrid) {
      add('39', ecdhLine, `Envoy ${MSG_STANDALONE_MLKEM_GROUP}`, DETAIL_39);
    }
    inEcdhList = false;
    ecdhLine = 0;
    sawMlKem = false;
    sawStandalone = false;
    sawHybrid = false;
    sawAnyCurve = false;
  }

  for (let i = 0; i < lines.length; i++) {
    const raw = stripConfigComment(lines[i], false);
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const line = i + 1;
    const indent = raw.length - raw.trimStart().length;

    if (hasMlkemGroupToken(trimmed)) anyMlKem = true;
    if (DRAFT_KYBER_GROUP_RE.test(trimmed)) {
      add(
        '39',
        line,
        'Envoy TLS configuration references a deprecated Kyber draft group; migrate to X25519MLKEM768 or SecP256r1MLKEM768.',
        DETAIL_39,
      );
    }
    if (inEcdhList) {
      if (indent >= ecdhIndent && trimmed.startsWith('-')) {
        sawAnyCurve = true;
        if (hasMlkemGroupToken(trimmed)) sawMlKem = true;
        if (STANDALONE_MLKEM_GROUP_RE.test(trimmed)) sawStandalone = true;
        if (HYBRID_MLKEM_GROUP_RE.test(trimmed)) sawHybrid = true;
        continue;
      }
      flushEcdh();
    }
    const ecdhStart = ENVOY_ECDH_START_RE.exec(raw);
    if (ecdhStart) {
      const rest = ecdhStart[1].trim();
      if (rest.startsWith('[')) {
        if (!hasMlkemGroupToken(rest)) {
          add(
            '39',
            line,
            'Envoy ecdh_curves omits RFC 10024 hybrid PQC groups (X25519MLKEM768 / SecP256r1MLKEM768).',
            DETAIL_39,
          );
        } else if (isStandaloneOnlyMlkemGroup(rest)) {
          add('39', line, `Envoy ${MSG_STANDALONE_MLKEM_GROUP}`, DETAIL_39);
        }
      } else {
        inEcdhList = true;
        ecdhLine = line;
        ecdhIndent = indent;
      }
      continue;
    }
    const minTls = ENVOY_MIN_TLS_RE.exec(trimmed);
    if (minTls && OLD_TLS_RE.test(minTls[1])) {
      add('36', line, oldTlsMessage('Envoy', 'tls_minimum_protocol_version'), DETAIL_36);
    }
    if (minTls && !/^TLSv1_3$/i.test(minTls[1])) {
      preTls13Line = line;
    }
  }
  flushEcdh();
  if (preTls13Line && anyMlKem) {
    add(
      '39',
      preTls13Line,
      'Envoy configures PQC hybrid curves with tls_minimum_protocol_version below TLSv1_3; enforce TLSv1_3 for PQC endpoints.',
      DETAIL_39,
    );
  }
}

function inspectPgbouncerPqc(lines, add) {
  for (let i = 0; i < lines.length; i++) {
    const stripped = stripConfigComment(lines[i], true).trim();
    if (!stripped) continue;
    const line = i + 1;
    if (DRAFT_KYBER_GROUP_RE.test(stripped)) {
      add(
        '39',
        line,
        'pgbouncer.ini references a deprecated Kyber draft group; use RFC 10024 groups with OpenSSL 3.5+.',
        DETAIL_39,
      );
    }
    const pgbMode = /\b(?:client|server)_tls_sslmode\s*=\s*(\w+)/i.exec(stripped);
    if (pgbMode) {
      const mode = pgbMode[1].toLowerCase();
      if (mode === 'prefer') add('40', line, MSG_PGB_SSLMODE, DETAIL_40);
      else if (mode === 'allow') add('40', line, MSG_PGB_SSLMODE_ALT, DETAIL_40);
    }
    const proto = PGB_TLS_PROTO_RE.exec(stripped);
    if (proto) {
      const val = proto[2].trim().toLowerCase();
      const versions = pgbouncerTlsVersions(val);
      if (versions.has('tlsv1.0') || versions.has('tlsv1.1')) {
        add('36', line, oldTlsMessage('PgBouncer', `${proto[1].toLowerCase()}_tls_protocols`), DETAIL_36);
      }
      if (val !== 'tlsv1.3') {
        add(
          '40',
          line,
          `pgbouncer.ini ${proto[1]}_tls_protocols allows pre-TLS 1.3; require tlsv1.3 and verify PgBouncer is linked against OpenSSL 3.5+ on both client and server hops.`,
          DETAIL_40,
        );
      }
    }
  }
}

function inspectOpensslCnfPqc(lines, add) {
  let hasFipsProp = false;
  let hasFipsInclude = false;
  let fipsLine = 0;
  for (let i = 0; i < lines.length; i++) {
    const stripped = stripConfigComment(lines[i], false).trim();
    if (!stripped) continue;
    const line = i + 1;
    if (OPENSSL_FIPS_PROP_RE.test(stripped)) {
      hasFipsProp = true;
      fipsLine = line;
    }
    if (/^\.include\b[^\r\n]{0,256}fipsmodule\.cnf/i.test(stripped)) {
      hasFipsInclude = true;
    }
    if (DRAFT_KYBER_GROUP_RE.test(stripped)) {
      add(
        '39',
        line,
        'OpenSSL configuration references a deprecated Kyber draft group; migrate to RFC 10024 ML-KEM groups.',
        DETAIL_39,
      );
    }
    const groupsMatch = /^\s*Groups\s*=\s*(.{1,512})$/i.exec(stripped);
    if (groupsMatch && hasMlkemGroupToken(groupsMatch[1]) && DEFAULT_GROUP_TOKEN_RE.test(groupsMatch[1])) {
      add(
        '39',
        line,
        'OpenSSL configuration mixes DEFAULT with PQC Groups; on OpenSSL 3.5.0-3.5.5 / 3.6.0-3.6.1, DEFAULT flattens group tuples and can silently downgrade TLS 1.3 key exchange to classical groups (CVE-2026-2673). List explicit groups instead of DEFAULT.',
        DETAIL_39,
      );
    }
    if (groupsMatch && isStandaloneOnlyMlkemGroup(groupsMatch[1])) {
      add('39', line, `OpenSSL configuration ${MSG_STANDALONE_MLKEM_GROUP}`, DETAIL_39);
    }
    if (/\boqsprovider\b|\boqs-provider\b/i.test(stripped)) {
      add(
        '41',
        line,
        'OpenSSL configuration loads experimental oqs-provider; use native OpenSSL 3.5+ ML-KEM/ML-DSA/SLH-DSA providers for FIPS 203-205 workloads.',
        DETAIL_41,
      );
    }
  }
  if (hasFipsProp && !hasFipsInclude) {
    add(
      '46',
      fipsLine,
      'OpenSSL config sets default_properties = fips=yes without including fipsmodule.cnf; generate and include fipsmodule.cnf from CMVP-validated OpenSSL FIPS Provider 3.5.9 (#5586).',
      DETAIL_46,
    );
  }
}

function inspectContainerPqc(lines, add) {
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    if (/^\s*#/.test(raw)) continue;
    const line = i + 1;
    if (DRAFT_KYBER_GROUP_RE.test(raw)) {
      add(
        '39',
        line,
        'Container configuration references a deprecated Kyber draft group; migrate to RFC 10024 groups.',
        DETAIL_39,
      );
    }
    const csql = CLOUD_SQL_PROXY_IMAGE_RE.exec(raw);
    if (csql) {
      const ver = [Number(csql[1]), Number(csql[2]), Number(csql[3])];
      const oldV2 = ver[0] === 2 && semverLt(ver, [2, 15, 2]);
      const oldV1 = ver[0] === 1 && semverLt(ver, [1, 37, 6]);
      if (oldV2 || oldV1 || ver[0] < 1) {
        add(
          '40',
          line,
          'Cloud SQL Auth Proxy container image predates X25519MLKEM768 PQC TLS support (v2.15.2+ / v1.37.6+); upgrade proxy image to eliminate the proxy-hop blind spot.',
          DETAIL_40,
        );
      }
    }
  }
}

function stripSqlRangePreserveLines(text, from, to) {
  let out = '';
  let i = from;
  let inSingle = false;
  let inEscapeSingle = false;
  let inDouble = false;
  let dollarTag = null;
  let blockDepth = 0;

  while (i < to) {
    const ch = text[i];
    if (blockDepth > 0) {
      if (ch === '\r' || ch === '\n') {
        out += ch;
        i++;
      } else if (ch === '/' && i + 1 < to && text[i + 1] === '*') {
        blockDepth++;
        i += 2;
      } else if (ch === '*' && i + 1 < to && text[i + 1] === '/') {
        blockDepth--;
        if (blockDepth === 0) out += ' ';
        i += 2;
      } else {
        i++;
      }
      continue;
    }
    if (dollarTag !== null) {
      if (ch === '$' && i + dollarTag.length <= to && text.startsWith(dollarTag, i)) {
        out += dollarTag;
        i += dollarTag.length;
        dollarTag = null;
      } else {
        out += ch;
        i++;
      }
      continue;
    }
    if (inSingle) {
      out += ch;
      if (inEscapeSingle && ch === '\\' && i + 1 < to) {
        out += text[i + 1];
        i += 2;
        continue;
      }
      if (ch === "'") {
        if (i + 1 < to && text[i + 1] === "'") {
          out += "'";
          i += 2;
          continue;
        }
        inSingle = false;
        inEscapeSingle = false;
      }
      i++;
      continue;
    }
    if (inDouble) {
      out += ch;
      if (ch === '"') {
        if (i + 1 < to && text[i + 1] === '"') {
          out += '"';
          i += 2;
          continue;
        }
        inDouble = false;
      }
      i++;
      continue;
    }
    if (ch === '-' && i + 1 < to && text[i + 1] === '-') {
      while (i < to && text[i] !== '\n' && text[i] !== '\r') i++;
      continue;
    }
    if (ch === '/' && i + 1 < to && text[i + 1] === '*') {
      blockDepth = 1;
      i += 2;
      continue;
    }
    if (ch === '$') {
      const tag = matchDollarTag(text, i);
      if (tag && i + tag.length <= to) {
        dollarTag = tag;
        out += tag;
        i += tag.length;
        continue;
      }
    }
    if (ch === "'") {
      const prev = i > from ? text[i - 1] : '';
      const prev2 = i > from + 1 ? text[i - 2] : '';
      inSingle = true;
      inEscapeSingle = (prev === 'E' || prev === 'e') && !/[A-Za-z0-9_$]/.test(prev2);
      out += ch;
      i++;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      out += ch;
      i++;
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

// Strictly linear O(N) SQL comment stripper preserving newline count (strips -- and nested /* */),
// respecting PostgreSQL dollar-quoted literals ($$ / $tag$) and COPY ... FROM stdin data blocks.
function stripSqlCommentsPreserveLines(text) {
  const blocks = findCopyDataBlocks(text);
  if (blocks.length === 0) return stripSqlRangePreserveLines(text, 0, text.length);
  let out = '';
  let pos = 0;
  for (const block of blocks) {
    if (block.start > pos) {
      out += stripSqlRangePreserveLines(text, pos, block.start);
    }
    // Isolate each COPY data row so an unclosed /*, ', or $$ in a data row cannot leak across rows or past \.
    let rowStart = block.start;
    while (rowStart < block.rowsEnd) {
      let rowEnd = rowStart;
      while (rowEnd < block.rowsEnd && text[rowEnd] !== '\n' && text[rowEnd] !== '\r') rowEnd++;
      out += stripSqlRangePreserveLines(text, rowStart, rowEnd);
      if (rowEnd < block.rowsEnd) {
        if (text[rowEnd] === '\r' && rowEnd + 1 < block.rowsEnd && text[rowEnd + 1] === '\n') {
          out += '\r\n';
          rowStart = rowEnd + 2;
        } else {
          out += text[rowEnd];
          rowStart = rowEnd + 1;
        }
      } else {
        rowStart = rowEnd;
      }
    }
    // Preserve newlines across the \. terminator region [rowsEnd, end) without carrying state across it.
    for (let k = block.rowsEnd; k < block.end; k++) {
      const c = text[k];
      if (c === '\r' || c === '\n') out += c;
    }
    pos = block.end;
  }
  if (pos < text.length) {
    out += stripSqlRangePreserveLines(text, pos, text.length);
  }
  return out;
}

function inspectSqlPqc(cleanText, filePath, add) {
  const statements = extractSqlStatements(cleanText);
  const codeLines = stripSqlCommentsPreserveLines(cleanText).split(/\r\n|\r|\n/);
  // Single linear pass over comment-free statements to record columns that set STORAGE EXTERNAL.
  const alterExternalCols = new Set();
  for (const stmt of statements) {
    for (const m of stmt.text.matchAll(ALTER_STORAGE_EXT_RE)) {
      alterExternalCols.add(m[1].toLowerCase());
    }
  }

  // 1. Line-level checks inside CREATE/ALTER TABLE for BYTEA STORAGE EXTERNAL and Base64 TEXT PQC columns.
  for (let i = 0; i < codeLines.length; i++) {
    const codeLine = codeLines[i].trim();
    if (!codeLine) continue;
    const line = i + 1;

    const colMatch = TABLE_COL_LINE_RE.exec(codeLine);
    if (colMatch) {
      const colName = colMatch[1];
      const colType = colMatch[2].toUpperCase();
      const rest = colMatch[3] || '';
      if (PQC_COL_NAME_RE.test(colName)) {
        if (colType === 'BYTEA' && !/\bSTORAGE\s+EXTERNAL\b/i.test(rest)) {
          if (!alterExternalCols.has(colName.toLowerCase())) {
            add(
              '42',
              line,
              'PQC ciphertext/signature BYTEA column omits STORAGE EXTERNAL; incompressible PQC values exceed the ~2,032 B TOAST threshold and waste CPU on futile LZ4/pglz compression.',
              DETAIL_42,
            );
          }
        } else if (colType.startsWith('TEXT') || colType.startsWith('VARCHAR') || colType.startsWith('CHARACTER')) {
          add(
            '42',
            line,
            'PQC ciphertext/signature column uses TEXT/VARCHAR (Base64 adds ~33% storage bloat); store raw binary bytes in BYTEA STORAGE EXTERNAL.',
            DETAIL_42,
          );
        }
      }
    }
  }

  // 2. Statement-level checks for pgcrypto, B-tree 2,704 B limit on PQC columns, and per-row bloat.
  for (const stmt of statements) {
    const text = stmt.text;
    const line = stmt.startLine;

    if (PGCRYPTO_EXT_RE.test(text)) {
      add(
        '42',
        line,
        'CREATE EXTENSION pgcrypto detected; exclude pgcrypto for PQC workloads (no PQC support, non-AEAD primitives, CVE-2026-2005 RCE) and perform envelope encryption in Node.js with core sha256(bytea) for hash indexes.',
        DETAIL_42,
      );
    } else if (PGCRYPTO_FN_RE.test(text)) {
      add(
        '42',
        line,
        'pgcrypto database-side encryption function detected; move encryption to the Node.js application layer using AES-256-GCM envelope encryption + ML-KEM/KMS KEK wrapping.',
        DETAIL_42,
      );
    }

    const idxMatch = CREATE_INDEX_COLS_RE.exec(text);
    if (idxMatch && !/\bUSING\s+(?:hash|gin|gist|brin)\b/i.test(text)) {
      const cols = idxMatch[1]
        .split(',')
        .map((c) => c.trim().split(/\s+/)[0].replace(/^"|"$/g, ''));
      for (const col of cols) {
        if (PQC_INDEX_COL_RE.test(col) && !PQC_HASH_SUFFIX_RE.test(col)) {
          add(
            '42',
            line,
            'Direct B-tree index on a PQC signature/ciphertext/key column risks exceeding PostgreSQL B-tree v4 maximum 2,704 bytes (ML-DSA-65 is 3,309 B); index a 32 B GENERATED ALWAYS AS (sha256(col)) STORED column instead.',
            DETAIL_42,
          );
          break;
        }
      }
    }

    if (
      /\bCREATE\s+TABLE\b/i.test(text) &&
      /\b(?:kem_ciphertext|kem_ct|ml_kem_ct)\b/i.test(text) &&
      /\b(?:ml_dsa_sig|slh_dsa_sig|signature_bytes|pqc_signature)\b/i.test(text) &&
      !/\b(?:envelope|checkpoint|merkle)\b/i.test(text)
    ) {
      add(
        '42',
        line,
        'Single table stores both per-row KEM ciphertext and PQC signature (~4.4 KB/row); for high-volume tables, switch to hierarchical tenant/epoch DEK envelopes + SHA-384 Merkle batch checkpoints.',
        DETAIL_42,
      );
    }
  }
}

function isClassicalOnlyGroupList(value) {
  if (typeof value !== 'string' || !value.trim()) return false;
  if (RECOMMENDED_HYBRID_GROUPS.test(value)) return false;
  const tokens = value
    .split(/[:/,\s;]+/)
    .map((t) => t.trim())
    .filter((t) => t && t !== '*' && t !== '?' && !t.startsWith('!') && !t.startsWith('+') && !t.startsWith('-') && !t.startsWith('@'));
  if (!tokens.length) return false;
  return tokens.every((t) => CLASSICAL_GROUP_TOKEN_RE.test(t));
}

function isShortLiteralIvNode(node) {
  if (!node) return false;
  if (node.type === 'Literal' && typeof node.value === 'string') return node.value.length < 12;
  if (node.type === 'TemplateLiteral' && node.expressions.length === 0) {
    return node.quasis.map((q) => q.value.raw).join('').length < 12;
  }
  if (node.type === 'CallExpression' && node.callee && node.callee.type === 'MemberExpression') {
    const prop = memberPropName(node.callee);
    if (prop !== 'from' && prop !== 'alloc') return false;
    const a0 = node.arguments[0];
    const encArg = node.arguments[1];
    const encName =
      encArg && encArg.type === 'Literal' && typeof encArg.value === 'string' ? encArg.value.toLowerCase() : '';
    if (a0 && a0.type === 'Literal') {
      if (typeof a0.value === 'string') {
        if (encName === 'hex') return a0.value.length !== 24;
        if (encName === 'base64') return Buffer.from(a0.value, 'base64').length !== 12;
        return a0.value.length < 12;
      }
      if (Array.isArray(a0.value)) return a0.value.length < 12;
      if (typeof a0.value === 'number') return a0.value < 12;
    }
    if (a0 && a0.type === 'ArrayExpression') return a0.elements.length < 12;
    if (a0 && a0.type === 'TemplateLiteral' && a0.expressions.length === 0) {
      return a0.quasis.map((q) => q.value.raw).join('').length < 12;
    }
  }
  return false;
}

// A literal IV must keep the "static literal" finding even when written as Buffer.from(s, 'utf8'):
// fixedTokenValue concatenates the encoding name, so the original length test never matched 16.
function isStaticIvNode(node) {
  if (!node) return false;
  if (node.type === 'Literal' && typeof node.value === 'string') return true;
  if (node.type === 'TemplateLiteral' && node.expressions.length === 0) return true;
  if (node.type === 'CallExpression' && memberPropName(node.callee) === 'from') {
    const a0 = node.arguments[0];
    if (!a0) return false;
    if (a0.type === 'Literal' || (a0.type === 'TemplateLiteral' && a0.expressions.length === 0)) return true;
    if (a0.type === 'ArrayExpression' && a0.elements.every((el) => el && el.type === 'Literal')) return true;
  }
  if (node.type === 'CallExpression' && memberPropName(node.callee) === 'alloc') return true;
  if (node.type === 'NewExpression' && node.callee && node.callee.name === 'Uint8Array') {
    const a0 = node.arguments[0];
    if (!a0) return true;
    if (a0.type === 'Literal' && typeof a0.value === 'number') return true;
    if (a0.type === 'ArrayExpression' && a0.elements.every((el) => el && el.type === 'Literal')) return true;
  }
  if (node.type === 'CallExpression' && memberPropName(node.callee) === 'of') return true;
  return false;
}

function cipherPolicyMessage(algorithm) {
  if (/^aes-128-(?:gcm|ccm)$/i.test(algorithm)) {
    return `${algorithm.toUpperCase()} is an AEAD cipher with a 128-bit key. The project policy calls for AES-256-GCM for encryption at rest.`;
  }
  return 'The selected non-AEAD cipher does not authenticate ciphertext. Use AES-256-GCM with a unique 12-byte IV per key and row/tenant AAD.';
}

const MSG_SHORT_AEAD_IV =
  'AEAD createCipheriv uses a literal nonce shorter than the NIST SP 800-38D recommended 96 bits; GCM accepts any length, so an 8- or 10-byte mistake passes unnoticed. Use randomBytes(12).';
const MSG_PQC_DIGEST_ALG =
  'PQC ML-KEM/ML-DSA/SLH-DSA passed to a digest/hash API (createHash/createHmac); these are KEM and signature algorithms, not hash functions. Use SHA3-256/SHA-384 for the combiner and sign(null, ...) for FIPS 204/205.';
const MSG_PINNED_CLASSICAL_GROUPS =
  'TLS options pin an explicit group list that is classical-only; an explicit list replaces the OpenSSL default (PostgreSQL 18/19 ssl_groups defaults to X25519:prime256v1), so the hybrid group is never offered. Add X25519MLKEM768 (RFC 10024).';
const MSG_PQC_GROUPS_NOWHERE =
  'Hybrid PQC groups are configured but no ecdhCurve/ssl_groups option is set in this repository; the runtime default decides the group and may be classical-only. Pin X25519MLKEM768:SecP256r1MLKEM768 explicitly and prove the negotiated group.';
const MSG_GROUP_PROOF =
  'PQC TLS configured but no out-of-band group proof found (socket.getEphemeralKeyInfo / openssl s_client -groups / ssl_exporter serverinfo). pg_stat_ssl has no key-exchange group column, so a SQL-only PQC claim cannot show the negotiated group.';
const MSG_CHAIN_SIG_FAMILY =
  'PQC certificate path without a chain signature-family check; a PQ leaf under a classical CA is only half PQ. Compare signatureAlgorithmOid (or signature_algorithms_cert) for every certificate in the chain.';
const MSG_SKIP_CHAIN_VERIFICATION =
  'Custom checkServerIdentity override detected; when it returns undefined, the host name is not verified and a certificate that the same CA issued for another host is accepted. Call tls.checkServerIdentity(host, cert) inside it and return its error.';
const MSG_WC_ENCAPSULATE =
  'WebCrypto SubtleCrypto.encapsulate/decapsulate used in this module; derive the AES key through HKDF (SP 800-227 combiner) and confirm crypto.subtle.supports("encapsulate", { name: "ML-KEM" }) on every target runtime.';
const MSG_RAW_PUBLIC_EXPORT =
  'ML-KEM/ML-DSA KeyObject exported with format "raw-public"; Node.js exports ML-KEM public keys as spki and exposes raw bytes through subtle.getPublicKey(). Exporting a PKCS#8 ML-KEM key as raw-public fails at runtime.';
const MSG_MULTI_INSTANCE_WEB_DECAP =
  'The same ML-KEM private key is decapsulated more than once through WebCrypto in this module; import the private key once so malformed-ciphertext validation stays constant-time.';
const MSG_SSH_AGENT_SIGNATURE =
  'SSH agent signing detected on a PQC signature path; ssh-agent key search order can return a classical-key agent, so an ML-DSA signature may fall back to RSA/ECDSA. Pin the signer key or set the agent socket explicitly.';
const MSG_CNSA2_MID_TIER =
  'CNSA 2.0 / high-value boundary uses mid-tier ML-KEM-768 or ML-DSA-65; NSA PP-26-4956 requires the top parameter set (ML-KEM-1024 / ML-DSA-87, TLS SecP384r1MLKEM1024) for new NSS purchases from 2027-01-01.';
const MSG_COMPOSITE_MLDSA =
  'Composite ML-DSA X.509 identifier detected (RFC 10073, OID 1.3.6.1.5.5.7.6.*); record it as composite, not pure ML-DSA (RFC 9881). Composite signatures provide EUF-CMA only — NOT RECOMMENDED where SUF-CMA is required.';
const MSG_HPKE_DHKEM_ONLY =
  'HPKE configured with DHKEM(X25519) (kemId 0x0020) without an ML-KEM KEM; a classical-only KEM is not post-quantum. Use ML-KEM-768 (kemId 0x0041) or ML-KEM-1024 (kemId 0x0042) per draft-ietf-hpke-pq.';
const MSG_SSH_CLASSICAL_KEX =
  'SSH KexAlgorithms lists classical-only key exchange; add an RFC 10042 hybrid (mlkem768x25519-sha256, mlkem768nistp256-sha256, mlkem1024nistp384-sha384) or sntrup761x25519-sha512, and enable WarnWeakCrypto (OpenSSH 10.1+ client warning, 10.6+ sshd logging) to surface non-PQ negotiation.';
const MSG_SSH_WEAK_DH =
  'SSH KexAlgorithms includes a weak finite-field group (diffie-hellman-group1-sha1 / group14-sha1); OpenSSH 10.0 disables finite-field DH by default — remove it and use an RFC 10042 hybrid.';
const MSG_SSH_WARN_WEAK_OFF =
  'sshd_config disables WarnWeakCrypto; non-PQ key exchange then negotiates silently. Keep WarnWeakCrypto enabled (OpenSSH 10.6+) so classical-only clients are logged.';
const MSG_CLASSICAL_FALLBACK =
  'Classical fallback after a PQC algorithm retirement is permitted (allowClassical / classicalFallback); a retired algorithm must never fall back to classical cryptography. Remove the fallback and fail closed.';
const SLH_LARGE_SIGNATURE_BYTES = new Map([
  ['192s', 16224],
  ['256s', 29792],
  ['192f', 35664],
  ['256f', 49856],
]);
function slhLargeSignatureMessage(param) {
  const bytes = SLH_LARGE_SIGNATURE_BYTES.get(param) || 0;
  return `SLH-DSA ${param} signature is ${bytes} B; store it as BYTEA STORAGE EXTERNAL, index a sha256() generated column instead of the signature, and keep it out of 4 KB cookies and small HTTP headers.`;
}
// Control 50: a high-value / CNSA 2.0 policy marker next to a mid-tier PQC algorithm.
const CNSA2_HIGH_VALUE_RE = /\b(?:cnsa\s*2(?:\.0)?|nsa\s+pp-26-4956|top-secret|high-value|high_value)\b/i;
const MID_TIER_PQC_RE = /\b(?:ml-kem-768|ml-dsa-65)\b/i;
// Control 51: RFC 10073 composite ML-DSA identifiers (OID arc 1.3.6.1.5.5.7.6.* and COMPSIG labels).
const COMPOSITE_OID_RE = /\b1\.3\.6\.1\.5\.5\.7\.6\.\d{1,3}\b/;
const COMPOSITE_MLDSA_RE =
  /\bCOMPSIG-MLDSA(?:44|65|87)\b|\bcomposite\b[^;\n]{0,80}\bml-dsa\b|\bml-dsa\b[^;\n]{0,80}\bcomposite\b/i;
// Control 52: HPKE with a classical-only KEM (DHKEM X25519, kemId 0x0020) and no ML-KEM KEM.
const DHKEM_ONLY_RE = /\bkemId\b\s*[:=]\s*(?:0x0020|32)\b|\bDHKEM\s*\(\s*X25519\s*\)/i;
const MLKEM_KEM_ID_RE = /\b(?:ml-kem-(?:512|768|1024)|0x004[012])\b/i;
// Control 53: RFC 10042 hybrid SSH KEX names and the OpenSSH host-key algorithm.
const SSH_KEX_PQ_RE =
  /\b(?:mlkem768x25519-sha256|mlkem768nistp256-sha256|mlkem1024nistp384-sha384|sntrup761x25519-sha512(?:@openssh\.com)?)\b/i;
const SSH_KEX_CLASSICAL_RE =
  /\b(?:curve25519-sha256(?:@libssh\.org)?|ecdh-sha2-nistp(?:256|384|521)|diffie-hellman-group(?:1-sha1|14-sha1|14-sha256|16-sha512|18-sha512)(?:@openssh\.com)?)\b/i;
const SSH_MLDSA_HOSTKEY_RE = /\bssh-mldsa44-ed25519(?:@openssh\.com)?\b/i;
// Control 54: an explicitly permitted classical fallback after PQC retirement.
const CLASSICAL_FALLBACK_RE =
  /\b(?:allowClassical|classicalFallback|allowPqcFallback|pqcFallback|allowLegacyFallback)\s*[:=]\s*(?:true|1|['"]true['"])\b|\bfallbackToClassical\s*\(/i;
// Control 55: SLH-DSA 192/256 parameter sets (128s stays with control 43/45; the large sizes are here).
const SLH_LARGE_PARAM_RE = /\bslh-dsa-(?:sha2|shake)-(192|256)([sf])\b/i;
// Control 57 (v0.18.0): backup / WAL archive tooling and classical-only wrapping.
// Control 44 owns key lifecycle (rotation/retention/revocation); 57 owns the wrapping
// algorithm itself, so a tool mention without any ML-KEM/KMS wrapping marker is a finding.
const BACKUP_TOOL_RE = /\b(?:pg_basebackup|archive_command|wal-g|pgbackrest|barman)\b/i;
const BACKUP_CLASSICAL_WRAP_RE =
  /\bopenssl\s+enc\b[^;\n]{0,120}\b(?:aes-(?:128|256)-cbc|des-ede3)\b|\bopenssl\s+enc\s+-(?:aes128|aes256|des-ede3)\b/i;
const BACKUP_PQ_WRAP_RE = /\b(?:ml-kem-(?:512|768|1024)|ML-KEM|hybrid\s+wrap|kms|KMS)\b/i;
// Control 58 (v0.18.0): release artifact fetched/installed without an ML-DSA (or
// cosign/sigstore/gpg) signature check. A SHA256SUMS hash list alone is not a signature.
const RELEASE_ARTIFACT_DOWNLOAD_RE =
  /\b(?:curl|wget)\b[^;\n]{0,200}\.(?:tar\.gz|tgz|zip|whl)\b/i;
const RELEASE_SIG_VERIFY_RE =
  /\b(?:verifyRelease\w*|releaseSigning|signedRelease|cosign\s+verify|sigstore|gpg\s+--verify)\b|\bml-dsa\b[^;\n]{0,120}\b(?:release|artifact)\b|\b(?:release|artifact)\b[^;\n]{0,120}\bml-dsa\b/i;
const RELEASE_HASH_ONLY_RE = /\bSHA256SUMS\b|\bsha256sum\s+-c\b/i;
// Control 60 (v0.18.0): VPN / IPsec (IKEv2, ESP) classical-only DH/ECDH proposals.
const IPSEC_MARKER_RE =
  /\b(?:ipsec|ikev2|ike2|strongswan|swanctl|ike-proposal|esp-proposal|dh-group|dhgroup)\b/i;
const IPSEC_CLASSICAL_DH_RE =
  /\b(?:modp(?:1024|1536|2048|3072|4096|8192)|ecp(?:256|384|521)|diffie-hellman-group(?:1-sha1|14-sha1|14-sha256|16-sha512|18-sha512)|ecdh-sha2-nistp(?:256|384|521)|curve25519-sha256)\b/i;
// Control 61 (v0.18.0): HNDL long-term retention inventory markers.
const HNDL_MARKER_RE = /\b(?:HNDL|harvest-now-decrypt-later)\b|longTermRetention/i;
// Control 62 (v0.20.0): TLS session resumption. External session-cache hooks plus a
// multi-context / client-cert marker and no SNI/client-cert binding marker is the
// CVE-2026-143947 shape. PSK resumption without an ML-KEM hybrid group in the file
// leaves resumed handshakes classical-only (HNDL). TLS 0-RTT early data needs a
// replay bound; QUIC 0-RTT stays with control 59.
const SESSION_CACHE_HOOK_RE = /\b(?:newSession|resumeSession)\b/;
const MULTI_CONTEXT_RE = /\b(?:addContext|SNICallback|requestCert)\b/;
const SESSION_BINDING_RE =
  /\b(?:sessionBinding|bindSession|sessionContext|resumeBinding|servername|clientCert(?:ificate)?Fingerprint|peerCertificate)\b/i;
const PSK_RESUMPTION_RE =
  /\b(?:pskCallback|sessionTickets?\s*[:=]\s*true|ticketKeys|ssl_session_tickets\s+on)\b/i;
const TLS_EARLY_DATA_RE =
  /\b(?:earlyData\s*[:=]\s*true|maxEarlyData\s*[:=]\s*[1-9]\d*|ssl_early_data\s+on)\b/i;
const REPLAY_GUARD_RE =
  /\b(?:antiReplay|replayWindow|replayGuard|singleUseTicket|earlyDataReplay|idempotentOnly)\b/i;
// Control 63 (v0.20.0): TLS 1.3 handshake signature negotiation. A sigalgs list with
// classical schemes only silently downgrades cert_verify authentication; ML-DSA
// schemes (mldsa44/65/87, RFC 9881 profile) must be negotiable.
const SIGALGS_KEY_RE = /\b(?:sigalgs|signature_algorithms(?:_cert)?|signatureAlgorithms)\b/i;
const CLASSICAL_SIGALG_RE =
  /\b(?:ecdsa_secp(?:256r1|384r1|521r1)_(?:sha256|sha384|sha512)|rsa_pss_rsae_(?:sha256|sha384|sha512)|rsa_pkcs1_(?:sha256|sha384|sha512)|ed25519|ed448)\b/i;
const MLDSA_SIGALG_RE = /\b(?:mldsa(?:44|65|87)|ml-dsa-(?:44|65|87))\b/i;
// Control 64 (v0.20.0): ECH (draft-ietf-tls-esni). Classical-only HPKE KEM for the
// ECH config, plaintext SNI fallback, and a static ECH key with no rotation marker.
const ECH_MARKER_RE =
  /\b(?:echConfigList|echConfig|encryptedClientHello|ssl_ech|ech_grease|echKey|echPrivateKey)\b|\bECH\b/;
const ECH_PLAINTEXT_FALLBACK_RE =
  /\b(?:echFallback\s*[:=]\s*['"]?(?:plaintext|plain|off)|allowPlaintextSni\s*[:=]\s*true|ech_required\s+off|echRequired\s*[:=]\s*false)\b/i;
const ECH_STATIC_KEY_RE = /\b(?:echKey|echPrivateKey)\b/;
const KEY_ROTATION_RE = /\b(?:rotate\w*|rotation|refresh\w*|keyLifetime|maxKeyAge)\b/i;
// Control 65 (v0.20.0): formal-verification evidence. A verified claim without spec /
// trust-base evidence, or an unfinished-proof marker (sorry / native_decide / admit)
// next to a formal-verification context. Methodology reference only:
// arXiv:2612.11578 is Boolean noise stability, not cryptography.
const FORMAL_CLAIM_RE =
  /\b(?:formallyVerified\s*[:=]\s*true|formalVerification\s*[:=]\s*['"]?(?:verified|complete|done)|machine-checked)\b/i;
const FORMAL_EVIDENCE_RE =
  /\b(?:specFile|specGate|trustBase|trust-base|axioms|certificateChecker|proofCertificate|lean4?|coq|isabelle|tamarin|proverif)\b/i;
const UNFINISHED_PROOF_RE = /\b(?:sorry|native_decide|admit)\b/;
const FORMAL_CONTEXT_RE =
  /\b(?:formal\w*|lean4?|coq|isabelle|tamarin|proverif|cryptol|fstar|proof)\b/i;
// Control 66 (v0.20.0): HQC / FN-DSA identifier watchlist. Identifier registration is
// preparation; activation (enable flag, negotiated group/sigalg list entry) is not.
// Control 41 already flags the draft names themselves in production baselines.
const WATCHLIST_ALG_RE = /\b(?:HQC(?:-\d{3})?|FN-DSA(?:-\d{3,4})?|Falcon(?:-\d{3,4})?)\b/i;
const WATCHLIST_ACTIVATION_RE =
  /\b(?:enable(?:Hqc|FnDsa|Falcon)|(?:hqc|fnDsa|falcon)(?:Enabled)?\s*[:=]\s*true)\b|\b(?:groups|ecdhCurve|sigalgs|signatureAlgorithms|kexAlgorithms)\b[^;\n]{0,160}\b(?:HQC(?:-\d{3})?|FN-DSA(?:-\d{3,4})?|Falcon(?:-\d{3,4})?)\b/i;
const WATCHLIST_REGISTRY_RE =
  /\b(?:watchlist|identifierRegistry|alg_id|kek_alg_id|sig_alg_id|draftAlgWatchlist)\b/i;
const MSG_BACKUP_CLASSICAL_WRAP =
  'Backup or WAL encryption with openssl enc (CBC or 3DES) does not notice a file that somebody changed. Use an authenticated cipher such as AES-256-GCM, or sign the file and check the signature before a restore. A backup that stays secret for years also needs an ML-KEM hybrid key wrap (control 57).';
const MSG_BACKUP_NO_PQ_WRAP =
  'Backup/WAL archive tooling (pg_basebackup / archive_command / wal-g / pgBackRest / barman) is configured with no ML-KEM hybrid wrapping marker in this file; confirm the archive path is wrapped with an ML-KEM hybrid envelope (AES-256-GCM + ML-KEM KEM), not only classical encryption (control 57).';
const MSG_UNSIGNED_RELEASE_ARTIFACT =
  'Release artifact is downloaded (curl/wget .tar.gz/.tgz/.zip/.whl) with no ML-DSA signature verification in this file; verify the ML-DSA-65/87 signature and SHA256SUMS before installing (docs/release-signing.md, control 58). A hash list alone does not authenticate the publisher.';
const MSG_HASH_ONLY_RELEASE =
  'Release verification checks SHA256SUMS hashes but no ML-DSA signature verification is present in this file; a hash list alone does not authenticate the publisher — verify the ML-DSA-65/87 release signature too (docs/release-signing.md, control 58).';
const MSG_QUIC_CLASSICAL_ONLY =
  'QUIC / DoH / DoT / DoQ transport is configured with no ML-KEM hybrid TLS group in this file; negotiate a hybrid group (X25519MLKEM768 / SecP256r1MLKEM768 / SecP384r1MLKEM1024, RFC 10024) for QUIC, DoH, DoT and DoQ instead of classical-only TLS (control 59).';
const MSG_IPSEC_CLASSICAL_DH =
  'VPN/IPsec proposal uses classical-only DH/ECDH (modp / ecp / diffie-hellman-group / ecdh-sha2-nistp / curve25519-sha256) with no ML-KEM hybrid KEX; add an ML-KEM hybrid IKEv2 proposal (RFC 7296) and remove classical-only proposals (control 60).';
const MSG_HNDL_INVENTORY =
  'Long-term retention (HNDL) data is referenced without PQ-protection evidence; list it in the HNDL inventory (backups, WAL archives, audit logs) with its PQ wrapping status so pg-defense check can report it (control 61).';
const MSG_SESSION_RESUMPTION_UNBOUND =
  'External TLS session cache (newSession/resumeSession) is combined with multi-SNI contexts or client certificates without a binding marker; a session of one hostname can resume on another tenant (CVE-2026-143947). Bind sessions to the SNI name and client certificate, or disable them (control 62).';
const MSG_PSK_CLASSICAL_ONLY =
  'TLS PSK/session-ticket resumption is enabled with no ML-KEM hybrid group in this file, so resumed handshakes depend on classical secrets only and stay HNDL targets. Combine PSK resumption with hybrid key exchange (RFC 8446 §2.2, RFC 10024) or disable resumption (control 62).';
const MSG_TLS_EARLY_DATA_REPLAY =
  'TLS 0-RTT early data is enabled with no replay bound marker; early data is replayable by design (RFC 8446 §8). Require single-use tickets, a replay window, or idempotent-only early requests (control 62; QUIC 0-RTT is control 59).';
const MSG_SIGALGS_CLASSICAL_ONLY =
  'TLS signature_algorithms negotiation lists classical schemes only (ECDSA/RSA-PSS/Ed25519) with no ML-DSA scheme; cert_verify authentication silently downgrades to classical signatures. Add ML-DSA (mldsa44/65/87, RFC 9881; composite RFC 10073) and reject classical-only negotiation (control 63).';
const MSG_ECH_CLASSICAL_KEM =
  'ECH is configured with a classical-only HPKE KEM (DHKEM X25519, kemId 0x0020) and no ML-KEM KEM; the encrypted ClientHello key encapsulation stays classical. Use a hybrid/PQ HPKE KEM for the ECH config (control 64, HPKE criteria in control 52).';
const MSG_ECH_PLAINTEXT_FALLBACK =
  'ECH failure falls back to plaintext SNI; that negates the ECH protection goal. Reject the connection instead of retrying with a cleartext ClientHello (control 64).';
const MSG_ECH_STATIC_KEY =
  'A static ECH key is configured with no rotation marker; rotate ECH keys with the DNS HTTPS record update cycle so a compromised ECH key has a bounded window (control 64).';
const MSG_FORMAL_CLAIM_NO_EVIDENCE =
  'A formal-verification claim (formallyVerified / machine-checked) has no spec-file or trust-base evidence marker in this file; record the specification, trust base (axioms/tools/assumptions) and checker run as evidence, graded beyond KAT (control 65).';
const MSG_UNFINISHED_PROOF =
  'Unfinished-proof marker (sorry / native_decide / admit) appears in a formal-verification context; the proof is incomplete or trusts an unchecked decision procedure. Remove the marker and re-run the kernel/checker gate (control 65).';
const MSG_WATCHLIST_ACTIVATION =
  'HQC/FN-DSA is activated (enable flag or negotiated group/sigalg entry) while both are unfinalized drafts; register identifiers on the watchlist only and keep production negotiation on finalized FIPS 203-205 algorithms (control 66; draft-name baseline is control 41).';
const MSG_WATCHLIST_UNREGISTERED =
  'HQC/FN-DSA identifier appears with no watchlist/registry marker in this file; record it in the identifier watchlist (name/OID, standardization status) without enabling it, so the transition is prepared when the standard finalizes (control 66).';
// Control 67 (v0.21.0): ML-KEM decapsulation side-channel / failure oracle. The FO
// re-encryption comparison must be constant-time and implicit rejection must not
// leak an oracle (wolfSSL CVE-2026-10097 / CVE-2026-6330 partial-compare oracle,
// KyberSlash secret-dependent division, Clangover compiler-introduced branches).
// Static auxiliaries: pure-JS ML-KEM packages, explicit unsafe flags, and strict
// equality on a re-encrypted ciphertext variable (early-exit compare shape).
const PURE_JS_MLKEM_PKG_RE =
  /@noble\/post-quantum|['"](?:mlkem|kyber-crystals|crystals-kyber|ml-kem)(?:\/[^'"]{0,64})?['"]/;
const DECAP_UNSAFE_FLAG_RE =
  /\b(?:implicitRejection|constantTime|timingSafe|sideChannelSafe)\s*[:=]\s*false\b/;
const REENCRYPT_EQ_RE =
  /\b(?:ct2|ciphertext2|reencrypted\w{0,32}|encapsulated2)\b\s{0,8}===|===\s{0,8}(?:ct2|ciphertext2|reencrypted\w{0,32})\b/;
const DECAP_EVIDENCE_RE =
  /\b(?:constantTime|timingSafeEqual|implicitRejection|sideChannel|dudect|ct-verif)\b/i;
// Control 68 (v0.21.0): PQ DNSSEC. ML-DSA-44 is IANA algorithm 18; validation must
// actually verify PQ signatures, classical+PQ dual-signed zones must not downgrade
// to classical-only validation, and oversized responses need a TCP fallback path.
const DNSSEC_DISABLED_RE =
  /\b(?:dnssec-validation\s+(?:no|off)|dnssec\s*[:=]\s*false|validate-except\b|dnssecValidation\s*[:=]\s*['"]?(?:off|disabled|no)\b|val-permissive-mode\s*:\s*yes\b)/i;
const DNSSEC_ALG_LIST_RE =
  /\b(?:dnssecAlgorithms|dnssec_algorithms|allowedAlgorithms|algorithmAllowlist)\b[^;\n]{0,200}/i;
const DNSSEC_CLASSICAL_ALG_RE = /\b(?:RSASHA256|RSASHA512|ECDSAP256SHA256|ECDSAP384SHA384|ED25519|ED448)\b|\b(?:8|13|14|15|16)\b/;
const DNSSEC_PQ_ALG_RE = /\b(?:MLDSA44|ML-DSA-44|mldsa44)\b|\b18\b/;
const DNS_TCP_FALLBACK_OFF_RE =
  /\b(?:tcpFallback|dnsTcpFallback|useTcp|tcp_fallback)\s*[:=]\s*false\b/i;
const DNS_CONTEXT_RE = /\b(?:dns|dnssec|resolver|nameserver)\b/i;
// Control 36 strengthening (v0.21.0): Node.js 2026-12 CVE patterns. Relying on
// socket.authorized with requestCert + rejectUnauthorized:false keeps a stale
// true after TLS 1.2 renegotiation (CVE-2026-143942); a bracketed IPv6 literal
// in servername is verified as a DNS SAN (CVE-2026-143943).
const SOCKET_AUTHORIZED_RE = /\.authorized\b/;
const REQUEST_CERT_RE = /\brequestCert\s*[:=]\s*true\b/;
const REJECT_UNAUTH_FALSE_RE = /\brejectUnauthorized\s*[:=]\s*false\b/;
const TLS13_MIN_RE = /\bminVersion\s*[:=]\s*['"`]TLSv1\.3['"`]/;
const SERVERNAME_IPV6_RE = /\bservername\s*[:=]\s*['"`]\[/;
const MSG_PURE_JS_MLKEM =
  'Pure-JS ML-KEM package is used for decapsulation; JS timing is not constant-time and the FO re-encryption comparison can leak a failure oracle (control 67; wolfSSL CVE-2026-10097 class). Prefer native node:crypto ML-KEM and record constant-time evidence.';
const MSG_DECAP_UNSAFE_FLAG =
  'Decapsulation is configured with implicit rejection / constant-time protection disabled; FIPS 203 requires the comparison result not to be output, and a distinguishable failure is a decapsulation oracle (control 67).';
const MSG_REENCRYPT_EQ =
  'Strict equality compares a re-encrypted ciphertext variable; early-exit comparison of the FO re-encryption result leaks where the ciphertexts diverge (partial-compare oracle, CVE-2026-10097 class). Use a constant-time compare and implicit rejection (control 67).';
const MSG_DNSSEC_DISABLED =
  'DNSSEC validation is disabled or excepted, so forged DNS answers are accepted, whatever algorithm signs the zone. Enable validation in the resolver and record the policy (control 68).';
const MSG_DNSSEC_CLASSICAL_ONLY =
  'DNSSEC algorithm allowlist names classical algorithms only with no ML-DSA-44 (IANA algorithm 18); dual-signed zones downgrade to classical-only validation. Add algorithm 18 and reject classical-only validation for PQ-signed zones (control 68).';
const MSG_DNS_TCP_FALLBACK_OFF =
  'DNS TCP fallback is disabled in a DNS/DNSSEC context; ML-DSA-44 signatures (2,420 B) exceed the UDP budget, so truncated PQ responses need a TCP path (control 68).';
const MSG_SOCKET_AUTHORIZED_STALE =
  'Authorization relies on socket.authorized with requestCert + rejectUnauthorized: false and no TLSv1.3 floor; after TLS 1.2 renegotiation authorized can stay true for an untrusted certificate (CVE-2026-143942, fixed in Node.js 22.24.0 / 24.24.0 / 26.15.0). Pin minVersion to TLSv1.3 (control 36).';
const MSG_SERVERNAME_IPV6 =
  'servername is a bracketed IPv6 literal; Node.js < 22.24.0 / 24.24.0 / 26.15.0 verifies it as a DNS SAN instead of an IP SAN (CVE-2026-143943). Use a DNS hostname for servername (control 36).';
// Control 69 (v0.22.0): Merkle Tree Certificates / PLANTS. Still a WG draft
// (draft-ietf-plants-merkle-tree-certs); warnings only. Proof verification off,
// a checkpoint trusted with no cosigner policy, or a classical-only standalone
// fallback each defeat the design.
const MTC_MARKER_RE =
  /\b(?:merkleTreeCert\w*|mtcProof|mtcLandmark|cosigner\w*|inclusionProof|standaloneCert\w*|plantsMtc)\b|draft-ietf-plants|Merkle Tree Certificates?/i;
const MTC_PROOF_OFF_RE =
  /\b(?:verifyProof|proofVerification|verifyInclusionProof|mtcVerify)\s*[:=]\s*false\b/i;
const MTC_COSIGNER_RE = /\bcosigner\w*\b/i;
const MTC_STANDALONE_CLASSICAL_RE =
  /\bstandalone\w*\b[^;\n]{0,160}\b(?:ecdsa|rsa|ed25519|classical)\b/i;
// Control 66 strengthening (v0.22.0): Falcon/FN-DSA side channels (ePrint
// 2026/2124 floating-point leakage, ePrint 2026/2656 SamplerZ) make online
// signing need constant-time evidence; HQC/FN-DSA OIDs are unassigned while the
// FIPS drafts are unpublished, so a hardcoded OID is a defect.
const FALCON_SIGN_RE = /\b(?:falcon|fn-?dsa)\w*\s*(?:\.\s*)?(?:sign|signMessage)\s*\(|\bsign\w*\s*\([^;\n]{0,120}\b(?:falcon|fn-?dsa)\b/i;
const WATCHLIST_OID_RE =
  /\b(?:hqc|fn-?dsa|falcon)\w*\s*[:=]\s*['"]\d+(?:\.\d+){4,}['"]/i;
// Control 47 strengthening (v0.22.0): X-Wing is an individual draft, not a CFRG
// adopted document and not a TLS group; naming it in a TLS group list confuses
// the HPKE identifier/label with RFC 10024 group negotiation.
const XWING_TLS_GROUP_RE =
  /\b(?:groups|ecdhCurve|ssl_groups|sslGroups|kexAlgorithms)\b[^;\n]{0,200}\bX-?Wing\b/i;
const MSG_MTC_PROOF_OFF =
  'Merkle Tree Certificate inclusion-proof verification is disabled; the checkpoint signature alone does not bind this certificate to the log. Verify the inclusion proof and landmark freshness (control 69; draft-ietf-plants-merkle-tree-certs is still a WG draft).';
const MSG_MTC_NO_COSIGNER =
  'Merkle Tree Certificates are configured with no cosigner policy marker in this file; trusting a single log checkpoint removes the split-view protection. Record the cosigner policy and landmark freshness bound (control 69).';
const MSG_MTC_STANDALONE_CLASSICAL =
  'MTC standalone fallback accepts a classical-only certificate; the fallback path then bypasses the PQ log proof. Require the standalone certificate to meet the same PQ policy (control 69).';
const MSG_FALCON_ONLINE_SIGN =
  'Falcon/FN-DSA signing is called with no constant-time evidence marker in this file; 2026 side-channel results (ePrint 2026/2124 floating-point leakage, ePrint 2026/2656 SamplerZ) make online Falcon signing leak key material. Keep FN-DSA on the watchlist or record constant-time evidence (control 66).';
const MSG_WATCHLIST_OID_HARDCODED =
  'An HQC/FN-DSA OID is hardcoded while both FIPS drafts are unpublished and the identifiers unassigned; register the name on the watchlist only and do not pin an invented OID or group identifier (control 66).';
const MSG_XWING_TLS_GROUP =
  'X-Wing is named in a TLS group list; X-Wing is an individual draft (draft-connolly-cfrg-xwing-kem-11), not a CFRG-adopted document and not an RFC 10024 TLS group. Keep its HPKE identifier, label and input order separate from TLS group negotiation (controls 41/47).';
const MAX_WALK_STEPS = 200000;
const RECOMMENDED_HYBRID_GROUPS = /[Xx]25519MLKEM768|[Ss]ecP256r1MLKEM768|[Ss]ecP384r1MLKEM1024/;
const EXPLICIT_GROUP_LIST_KEYS = new Set(['ecdhCurve', 'groups', 'ssl_groups', 'sslGroups']);
const GROUP_LIST_SETTING_RE = /\b(?:ssl_groups|ecdhCurve|groups|sslGroups)\b\s*[:=]\s*['"]([^'"\r\n]{1,200})['"]/g;
const CLASSICAL_GROUP_TOKEN_RE =
  /^(?:X25519|prime256v1|secp256r1|P-256|secp384r1|P-384|secp521r1|P-521|X448|(?:ffdhe|modp)\d{3,4}|curveSM2)$/i;
const GROUP_PROOF_RE =
  /\bgetEphemeralKeyInfo\b|openssl\s+s_client\b|\bssl_exporter\s*\{|serverinfo={0,2}[A-Za-z_]{0,64}(?:KEX|CIPHER|GROUPS)|tls\.Socket\.(?:ssl|kexAssoc|supports)\b/;
const CHAIN_SIG_ALLOWLIST_RE = /signatureAlgorithmOid|signature_algorithms_cert|chainSigFamilies\s*[(=]/;
const MSG_SHORT_AUTH_TAG =
  'AEAD cipher configures authTagLength below 16 bytes (128 bits); Node.js permits short GCM/CCM tags (down to 4 bytes) that weaken forgery resistance and key commitment (NIST SP 800-38D / CVE-2026-34182 class). Require 16-byte authentication tags.';
const MSG_STATIC_AEAD_IV =
  'AEAD createCipheriv uses a static or all-zero IV/nonce literal; nonce reuse under AES-GCM/ChaCha20-Poly1305 breaks confidentiality and leaks the authentication key. Generate a fresh 12-byte randomBytes(12) nonce per encryption.';
const MSG_AEAD_NO_FINAL =
  'AEAD createDecipheriv calls update() without final(); omitting final() returns unauthenticated plaintext without verifying the authentication tag.';
const MSG_AEAD_NO_SET_AUTH_TAG =
  'AEAD createDecipheriv calls final() without setAuthTag(); pass the expected 16-byte authentication tag via setAuthTag() before calling final().';
const MSG_GCMSIV_EMPTY_AAD =
  'AES-GCM-SIV setAAD() receives a zero-length AAD buffer; OpenSSL 3.5.0-3.5.9 / 4.0.0-4.0.3 / 4.1.0 resets prior AAD on empty incremental AAD updates (CVE-2026-88823). Upgrade OpenSSL (>= 3.5.10) and supply non-empty AAD in a single call.';
const MSG_GCMSIV_MULTI_AAD =
  'Multiple AES-GCM-SIV setAAD() calls detected in this module; incremental AAD updates with any empty chunk reset earlier AAD on OpenSSL < 3.5.10 (CVE-2026-88823). Concatenate AAD into one Buffer and call setAAD() once.';
const MSG_DEFAULT_GROUP_DOWNGRADE =
  'TLS ecdhCurve mixes the OpenSSL DEFAULT keyword with PQC groups; on OpenSSL 3.5.0-3.5.5 / 3.6.0-3.6.1, DEFAULT flattens group tuples and can silently downgrade TLS 1.3 key exchange to classical groups (CVE-2026-2673). List explicit groups instead of DEFAULT.';
const MSG_RFC5929_PQC_CERT =
  'tls-server-end-point (RFC 5929) channel binding appears alongside ML-DSA/Ed25519 certificates; RFC 5929 lacks an intrinsic hash mapping for ML-DSA/Ed25519 (CVE-2026-54291 class). Prefer RFC 9266 tls-exporter (exportKeyingMaterial) or an ECDSA P-384 transition certificate.';
const MSG_SSLMODE_RETRY_WINDOW =
  'sslmode=prefer or allow does not require TLS: programs on libpq go on in plaintext when the server does not offer it, and node-postgres ignores an sslmode key in its options object. Write sslmode=verify-full in a connection string, or ssl: { rejectUnauthorized: true, ca } in the options object.';
const MSG_WRAP_CA_ALIAS =
  'CA certificate assigned through an alias key (rootCa, caFile, sslrootcert and the like). Node.js and node-postgres read only ssl.ca and ignore other names without an error, so the built-in CA list decides instead of this certificate. Put the certificate into ssl.ca.';
const MSG_PGB_SSLMODE_ALT =
  'pgbouncer.ini sslmode=allow attempts TLS but falls back to plaintext when the peer refuses, so one hop of a hybrid pair can silently stay classical; use require or verify-full on both client and server hops.';
const MSG_PGB_SSLMODE =
  'pgbouncer.ini sslmode=prefer saturates the configured TLS but never requires it, so a classical-only client or server hop keeps working; use require or verify-full on both client and server hops under a PQC policy (RFC 10024).';

function isStaticIvNode(node) {
  if (!node) return false;
  if (node.type === 'Literal' && typeof node.value === 'string') return true;
  if (node.type === 'TemplateLiteral' && node.expressions.length === 0) return true;
  if (node.type === 'CallExpression' && node.callee?.type === 'MemberExpression') {
    const obj = node.callee.object?.type === 'Identifier' ? node.callee.object.name : null;
    const prop = memberPropName(node.callee);
    if (obj === 'Buffer' && prop === 'alloc') return true;
    if (obj === 'Buffer' && prop === 'from') {
      const a0 = node.arguments[0];
      if (!a0) return false;
      if (a0.type === 'Literal' || (a0.type === 'TemplateLiteral' && a0.expressions.length === 0)) return true;
      if (a0.type === 'ArrayExpression' && a0.elements.every((el) => el && el.type === 'Literal')) return true;
    }
    if (obj === 'Uint8Array' && (prop === 'of' || prop === 'from')) {
      const a0 = node.arguments[0];
      if (prop === 'of') return node.arguments.every((el) => el && el.type === 'Literal');
      if (a0?.type === 'ArrayExpression' && a0.elements.every((el) => el && el.type === 'Literal')) return true;
    }
  }
  if (node.type === 'NewExpression' && node.callee?.type === 'Identifier' && node.callee.name === 'Uint8Array') {
    const a0 = node.arguments[0];
    if (!a0) return true;
    if (a0.type === 'Literal' && typeof a0.value === 'number') return true;
    if (a0.type === 'ArrayExpression' && a0.elements.every((el) => el && el.type === 'Literal')) return true;
  }
  return false;
}

function isZeroLengthAadNode(node) {
  if (!node) return false;
  const s = fixedStringValue(node);
  if (s === '') return true;
  if (node.type === 'CallExpression' && node.callee?.type === 'MemberExpression') {
    const obj = node.callee.object?.type === 'Identifier' ? node.callee.object.name : null;
    const prop = memberPropName(node.callee);
    const a0 = node.arguments[0];
    if (
      obj === 'Buffer' &&
      (prop === 'alloc' || prop === 'allocUnsafe' || prop === 'allocUnsafeSlow') &&
      a0?.type === 'Literal' &&
      a0.value === 0
    ) {
      return true;
    }
    if (obj === 'Buffer' && prop === 'from') {
      if (fixedStringValue(a0) === '') return true;
      if (a0?.type === 'ArrayExpression' && a0.elements.length === 0) return true;
    }
    if (obj === 'Uint8Array') {
      if (prop === 'of' && node.arguments.length === 0) return true;
      if (prop === 'from' && a0?.type === 'ArrayExpression' && a0.elements.length === 0) return true;
    }
  }
  if (node.type === 'NewExpression' && node.callee?.type === 'Identifier' && node.callee.name === 'Uint8Array') {
    const a0 = node.arguments[0];
    if (!a0) return true;
    if (a0.type === 'Literal' && a0.value === 0) return true;
    if (a0.type === 'ArrayExpression' && a0.elements.length === 0) return true;
  }
  return false;
}

function fixedTokenString(toks) {
  if (!toks || !toks.length) return null;
  if (toks.length === 1 && toks[0].type.label === 'string' && typeof toks[0].value === 'string') {
    return toks[0].value;
  }
  if (
    toks.length === 3 &&
    toks[0].type.label === '`' &&
    toks[1].type.label === 'template' &&
    toks[2].type.label === '`' &&
    typeof toks[1].value === 'string'
  ) {
    return toks[1].value;
  }
  return null;
}

function isLiteralArrayTokens(toks) {
  if (!toks || toks.length < 2 || toks[0].type.label !== '[' || toks[toks.length - 1].type.label !== ']') {
    return false;
  }
  for (let i = 1; i < toks.length - 1; i++) {
    const l = toks[i].type.label;
    if (l !== 'num' && l !== 'string' && l !== ',') return false;
  }
  return true;
}

function isStaticIvTokens(argTokens) {
  if (!argTokens || !argTokens.length) return false;
  // Strip trailing TypeScript `as Type` assertions on the IV expression.
  let toks = argTokens;
  for (let i = 0; i < toks.length; i++) {
    if (toks[i].type.label === 'name' && toks[i].value === 'as') {
      toks = toks.slice(0, i);
      break;
    }
  }
  if (!toks.length) return false;
  if (fixedTokenString(toks) !== null) return true;
  if (
    toks.length >= 4 &&
    toks[0].type.label === 'name' &&
    toks[0].value === 'Buffer' &&
    toks[1].type.label === '.' &&
    toks[2].type.label === 'name' &&
    toks[3].type.label === '('
  ) {
    if (toks[2].value === 'alloc') return true;
    if (toks[2].value === 'from') {
      // Extract first argument inside Buffer.from(...)
      const inner = [];
      let depth = 0;
      for (let i = 4; i < toks.length; i++) {
        const l = toks[i].type.label;
        if (depth === 0 && (l === ',' || l === ')')) break;
        if (l === '(' || l === '[' || l === '{') depth++;
        else if (l === ')' || l === ']' || l === '}') depth--;
        inner.push(toks[i]);
      }
      if (fixedTokenString(inner) !== null || isLiteralArrayTokens(inner)) return true;
    }
  }
  if (
    toks.length >= 3 &&
    toks[0].type.label === 'new' &&
    toks[1].type.label === 'name' &&
    toks[1].value === 'Uint8Array' &&
    toks[2].type.label === '('
  ) {
    const inner = [];
    let depth = 0;
    for (let i = 3; i < toks.length; i++) {
      const l = toks[i].type.label;
      if (depth === 0 && l === ')') break;
      if (l === '(' || l === '[' || l === '{') depth++;
      else if (l === ')' || l === ']' || l === '}') depth--;
      inner.push(toks[i]);
    }
    if (
      inner.length === 0 ||
      (inner.length === 1 && inner[0].type.label === 'num') ||
      isLiteralArrayTokens(inner)
    ) {
      return true;
    }
  }
  if (
    toks.length >= 4 &&
    toks[0].type.label === 'name' &&
    toks[0].value === 'Uint8Array' &&
    toks[1].type.label === '.' &&
    toks[2].type.label === 'name' &&
    toks[3].type.label === '('
  ) {
    const inner = [];
    let depth = 0;
    for (let i = 4; i < toks.length; i++) {
      const l = toks[i].type.label;
      if (depth === 0 && l === ')') break;
      if (l === '(' || l === '[' || l === '{') depth++;
      else if (l === ')' || l === ']' || l === '}') depth--;
      inner.push(toks[i]);
    }
    if (toks[2].value === 'of') {
      return inner.every((t) => t.type.label === 'num' || t.type.label === 'string' || t.type.label === ',');
    }
    if (toks[2].value === 'from') {
      return isLiteralArrayTokens(inner);
    }
  }
  return false;
}

function isZeroLengthAadTokens(argTokens) {
  if (!argTokens || !argTokens.length) return false;
  let toks = argTokens;
  for (let i = 0; i < toks.length; i++) {
    if (toks[i].type.label === 'name' && toks[i].value === 'as') {
      toks = toks.slice(0, i);
      break;
    }
  }
  if (!toks.length) return false;
  if (fixedTokenString(toks) === '') return true;
  if (
    toks.length >= 4 &&
    toks[0].type.label === 'name' &&
    toks[0].value === 'Buffer' &&
    toks[1].type.label === '.' &&
    toks[2].type.label === 'name' &&
    toks[3].type.label === '('
  ) {
    const fn = toks[2].value;
    const inner = [];
    let depth = 0;
    for (let i = 4; i < toks.length; i++) {
      const l = toks[i].type.label;
      if (depth === 0 && (l === ',' || l === ')')) break;
      if (l === '(' || l === '[' || l === '{') depth++;
      else if (l === ')' || l === ']' || l === '}') depth--;
      inner.push(toks[i]);
    }
    if (
      (fn === 'alloc' || fn === 'allocUnsafe' || fn === 'allocUnsafeSlow') &&
      inner.length === 1 &&
      inner[0].type.label === 'num' &&
      inner[0].value === 0
    ) {
      return true;
    }
    if (fn === 'from') {
      if (fixedTokenString(inner) === '') return true;
      if (inner.length === 2 && inner[0].type.label === '[' && inner[1].type.label === ']') return true;
    }
  }
  if (
    toks.length >= 3 &&
    toks[0].type.label === 'new' &&
    toks[1].type.label === 'name' &&
    toks[1].value === 'Uint8Array' &&
    toks[2].type.label === '('
  ) {
    const inner = [];
    let depth = 0;
    for (let i = 3; i < toks.length; i++) {
      const l = toks[i].type.label;
      if (depth === 0 && l === ')') break;
      if (l === '(' || l === '[' || l === '{') depth++;
      else if (l === ')' || l === ']' || l === '}') depth--;
      inner.push(toks[i]);
    }
    if (
      inner.length === 0 ||
      (inner.length === 1 && inner[0].type.label === 'num' && inner[0].value === 0) ||
      (inner.length === 2 && inner[0].type.label === '[' && inner[1].type.label === ']')
    ) {
      return true;
    }
  }
  if (
    toks.length >= 4 &&
    toks[0].type.label === 'name' &&
    toks[0].value === 'Uint8Array' &&
    toks[1].type.label === '.' &&
    toks[2].type.label === 'name' &&
    toks[3].type.label === '('
  ) {
    const fn = toks[2].value;
    const inner = [];
    let depth = 0;
    for (let i = 4; i < toks.length; i++) {
      const l = toks[i].type.label;
      if (depth === 0 && l === ')') break;
      if (l === '(' || l === '[' || l === '{') depth++;
      else if (l === ')' || l === ']' || l === '}') depth--;
      inner.push(toks[i]);
    }
    if (fn === 'of' && inner.length === 0) return true;
    if (fn === 'from' && inner.length === 2 && inner[0].type.label === '[' && inner[1].type.label === ']') {
      return true;
    }
  }
  return false;
}

// Single linear token pass over TypeScript source to inspect createCipheriv/createDecipheriv
// arguments (across nested commas and multiline calls) and track lexically scoped per-binding
// setAAD/update/final/setAuthTag without skipping nested call arguments.
function inspectTsAeadTokens(cleanText, fullCode, add) {
  if (!fullCode.includes('createCipheriv') && !fullCode.includes('createDecipheriv') && !fullCode.includes('setAAD')) {
    return;
  }
  const hasGcmSiv = /\baes-(?:128|192|256)-gcm-siv\b/i.test(fullCode);
  const tokens = [];
  for (const tok of tokensForReview(cleanText)) tokens.push(tok);

  const aeadBindings = [];
  // Per name, the scopes that declare it, innermost last: a lookup reads one entry and does not walk
  // every open brace.
  const declared = new Map();
  const openScopes = [[]];
  const chainTargets = new Map();
  const bodyParamShadows = new Map();
  const TYPE_EXIT_KEYWORDS = new Set([
    'const',
    'var',
    'function',
    'class',
    'export',
    'import',
    'return',
    'if',
    'for',
    'while',
    'try',
    'throw',
    'switch',
    'break',
    'continue',
    'do',
  ]);
  const TYPE_CONT_LABELS = new Set(['|', '&', '.', ',', '=>', ':', '?', '(', '[', '{']);
  let declName = null;
  let inTypeAnnot = false;
  let typeDepth = 0;
  let pendingAssign = null;

  function isAngleOpen(t) {
    return t?.type.label === '</>/<=/>=' && t.value === '<';
  }

  function isTypeCont(t) {
    return !!t && (TYPE_CONT_LABELS.has(t.type.label) || isAngleOpen(t));
  }

  function angleCloseDelta(t) {
    if (!t) return 0;
    if (t.type.label === '</>/<=/>=' && t.value === '>') return 1;
    if (t.type.label === '<</>>/>>>' && (t.value === '>>' || t.value === '>>>')) return t.value.length;
    return 0;
  }

  function declareHere(name, binding) {
    const scope = openScopes[openScopes.length - 1];
    if (!declared.has(name)) declared.set(name, []);
    const entries = declared.get(name);
    const last = entries[entries.length - 1];
    if (last?.scope === scope) {
      last.binding = binding;
      return;
    }
    entries.push({ scope, binding });
    scope.push(name);
  }

  function closeScope() {
    if (openScopes.length > 1) for (const name of openScopes.pop()) declared.get(name).pop();
  }

  function lookupActive(name) {
    return declared.get(name)?.at(-1)?.binding ?? null;
  }

  function clearPendingToNonAead() {
    if (pendingAssign) {
      declareHere(pendingAssign, null);
      pendingAssign = null;
    }
  }

  function readCallArgs(openParenIdx, maxTokens = 256) {
    const args = [];
    let cur = [];
    let depth = 0;
    let closeIdx = -1;
    for (let k = openParenIdx + 1; k < tokens.length && k - openParenIdx <= maxTokens; k++) {
      const t = tokens[k];
      const l = t.type.label;
      if (depth === 0 && l === ')') {
        if (cur.length) args.push(cur);
        closeIdx = k;
        break;
      }
      if (depth === 0 && l === ',') {
        args.push(cur);
        cur = [];
        continue;
      }
      if (l === '(' || l === '[' || l === '{' || l === '${') depth++;
      else if (l === ')' || l === ']' || l === '}') depth--;
      cur.push(t);
    }
    return { args, closeIdx };
  }

  function extractParamNames(openParenIdx) {
    const names = [];
    let depth = 0;
    let expectParam = true;
    for (let k = openParenIdx + 1; k < tokens.length && k - openParenIdx <= 128; k++) {
      const t = tokens[k];
      const l = t.type.label;
      if (depth === 0 && l === ')') return { names, closeIdx: k };
      if (l === '(' || l === '[' || l === '{' || isAngleOpen(t)) {
        depth++;
        continue;
      }
      if (l === ')' || l === ']' || l === '}') {
        if (depth > 0) depth--;
        continue;
      }
      const closeAngles = angleCloseDelta(t);
      if (closeAngles > 0) {
        depth = Math.max(0, depth - closeAngles);
        continue;
      }
      if (depth === 0) {
        if (l === ',') {
          expectParam = true;
        } else if (expectParam && l === 'name') {
          names.push(t.value);
          expectParam = false;
        } else if (l === ':' || l === '=') {
          expectParam = false;
        }
      }
    }
    return { names, closeIdx: -1 };
  }

  function findFunctionBodyBrace(afterCloseParenIdx) {
    if (afterCloseParenIdx >= tokens.length) return -1;
    if (tokens[afterCloseParenIdx].type.label === '{') return afterCloseParenIdx;
    if (tokens[afterCloseParenIdx].type.label !== ':') return -1;
    // Skip optional `: ReturnType` (including inline object types like `: { ok: Buffer }` and generics `: Promise<T>`).
    let depth = 0;
    for (let k = afterCloseParenIdx + 1; k < tokens.length && k - afterCloseParenIdx <= 128; k++) {
      const t = tokens[k];
      const l = t.type.label;
      if (depth === 0 && l === '{') {
        // `{` immediately after `:`, `|`, `&`, `=>`, `(`, `[`, `<` is part of the return type; otherwise it opens the body!
        const p = tokens[k - 1];
        if (!isTypeCont(p)) return k;
        depth++;
        continue;
      }
      if (l === '{' || l === '(' || l === '[' || isAngleOpen(t)) {
        depth++;
      } else if (l === '}' || l === ')' || l === ']') {
        if (depth > 0) depth--;
      } else {
        const closeAngles = angleCloseDelta(t);
        if (closeAngles > 0) depth = Math.max(0, depth - closeAngles);
        else if (depth === 0 && l === ';') return -1;
      }
    }
    return -1;
  }

  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    const label = tok.type.label;
    const prev = i > 0 ? tokens[i - 1] : null;
    const next = i + 1 < tokens.length ? tokens[i + 1] : null;

    // Handle TypeScript type annotations on declarations: `const d: { ... } = createDecipheriv(...)`
    // Exit cleanly on ASI/semicolonless statement boundaries without swallowing subsequent tokens.
    if (inTypeAnnot) {
      if (label === '{' || label === '(' || label === '[' || isAngleOpen(tok)) {
        typeDepth++;
        continue;
      }
      if (label === '}' || label === ')' || label === ']') {
        if (typeDepth > 0) {
          typeDepth--;
          continue;
        }
        inTypeAnnot = false;
        declName = null;
        // Fall through so outer `}` closes its scope cleanly.
      } else if (angleCloseDelta(tok) > 0 && typeDepth > 0) {
        typeDepth = Math.max(0, typeDepth - angleCloseDelta(tok));
        continue;
      } else if (typeDepth === 0) {
        if (label === '=' && (!prev || prev.type.label !== '=')) {
          inTypeAnnot = false;
          pendingAssign = declName;
          declName = null;
          continue;
        }
        if (label === ';') {
          inTypeAnnot = false;
          declName = null;
          continue;
        }
        if (
          TYPE_EXIT_KEYWORDS.has(label) ||
          (label === 'name' && (tok.value === 'let' || tok.value === 'async' || tok.value === 'type' || tok.value === 'interface')) ||
          (prev && tok.loc.start.line > prev.loc.end.line && !isTypeCont(prev) && !isTypeCont(tok))
        ) {
          inTypeAnnot = false;
          declName = null;
          // Fall through and process `tok` normally!
        } else {
          continue;
        }
      } else {
        continue;
      }
    }

    // Track function parameter lists (including generics `<T>` and `: ReturnType`) and attach shadow map to exact body `{`.
    if (label === 'function') {
      clearPendingToNonAead();
      declName = null;
      let pos = i + 1;
      if (pos < tokens.length && tokens[pos].type.label === '*') pos++;
      if (pos < tokens.length && tokens[pos].type.label === 'name') pos++;
      if (pos < tokens.length && isAngleOpen(tokens[pos])) {
        let gDepth = 1;
        pos++;
        for (let lim = 0; pos < tokens.length && gDepth > 0 && lim < 64; pos++, lim++) {
          if (isAngleOpen(tokens[pos])) gDepth++;
          else {
            const c = angleCloseDelta(tokens[pos]);
            if (c > 0) gDepth = Math.max(0, gDepth - c);
          }
        }
      }
      if (pos < tokens.length && tokens[pos].type.label === '(') {
        const { names, closeIdx } = extractParamNames(pos);
        if (closeIdx !== -1 && names.length) {
          const bodyBrace = findFunctionBodyBrace(closeIdx + 1);
          if (bodyBrace !== -1) bodyParamShadows.set(bodyBrace, names);
        }
      }
      continue;
    }
    if (label === '=>') {
      clearPendingToNonAead();
      declName = null;
      let arrowParams = null;
      if (prev?.type.label === 'name' && tokens[i - 2]?.type.label !== ':') {
        arrowParams = [prev.value];
      } else {
        // Walk backwards (bounded 128 tokens) skipping optional `: ReturnType` to locate the param list `(...)`.
        let closeParen = -1;
        let depth = 0;
        for (let k = i - 1; k >= 0 && i - k <= 128; k--) {
          const t = tokens[k];
          const l = t.type.label;
          if (depth === 0 && l === ')') {
            if (k === i - 1 || tokens[k + 1]?.type.label === ':') {
              closeParen = k;
              break;
            }
          }
          if (l === '}' || l === ']' || l === ')') {
            depth++;
          } else if (l === '{' || l === '[' || l === '(') {
            if (depth > 0) depth--;
          } else {
            const c = angleCloseDelta(t);
            if (c > 0) depth += c;
            else if (isAngleOpen(t) && depth > 0) depth--;
            else if (depth === 0 && (l === ';' || l === '=')) break;
          }
        }
        if (closeParen !== -1) {
          let pDepth = 0;
          for (let k = closeParen; k >= 0 && closeParen - k <= 128; k--) {
            const l = tokens[k].type.label;
            if (l === ')') pDepth++;
            else if (l === '(') {
              if (--pDepth === 0) {
                arrowParams = extractParamNames(k).names;
                break;
              }
            }
          }
        }
      }
      if (arrowParams && arrowParams.length && next?.type.label === '{') {
        bodyParamShadows.set(i + 1, arrowParams);
      }
      continue;
    }

    // Lexical block/function scope push/pop on braces.
    if (label === '{') {
      clearPendingToNonAead();
      declName = null;
      openScopes.push([]);
      for (const pName of bodyParamShadows.get(i) || []) declareHere(pName, null);
      continue;
    }
    if (label === '}') {
      clearPendingToNonAead();
      declName = null;
      closeScope();
      continue;
    }

    if (label === ';' || label === 'return' || label === 'if' || label === 'for' || label === 'while' || label === 'throw') {
      clearPendingToNonAead();
      declName = null;
      continue;
    }

    if (
      (label === 'const' || label === 'var' || (label === 'name' && tok.value === 'let')) &&
      next?.type.label === 'name'
    ) {
      clearPendingToNonAead();
      declName = next.value;
      continue;
    }

    if (declName && label === ':' && prev?.type.label === 'name' && prev.value === declName) {
      inTypeAnnot = true;
      typeDepth = 0;
      continue;
    }

    if (label === '=' && (!prev || prev.type.label !== '=')) {
      clearPendingToNonAead();
      if (declName) {
        pendingAssign = declName;
        declName = null;
      } else if (prev?.type.label === 'name') {
        const beforePrev = i > 1 ? tokens[i - 2] : null;
        if (!beforePrev || (beforePrev.type.label !== '.' && beforePrev.type.label !== ':')) {
          pendingAssign = prev.value;
        }
      }
      continue;
    }

    if (
      label === 'name' &&
      (tok.value === 'createCipheriv' || tok.value === 'createDecipheriv') &&
      next?.type.label === '('
    ) {
      const callLine = tok.loc.start.line;
      const fnName = tok.value;
      const targetVar = pendingAssign;
      pendingAssign = null;
      const { args, closeIdx } = readCallArgs(i + 1, 256);
      const alg = fixedTokenString(args[0]);
      if (alg && FLAGGED_SYMMETRIC_RE.test(alg)) {
        add('42', callLine, cipherPolicyMessage(alg), DETAIL_42);
      }
      if (alg && AEAD_CIPHER_RE.test(alg)) {
        const optToks = args[3];
        if (optToks) {
          for (let j = 0; j + 2 < optToks.length; j++) {
            const kTok = optToks[j];
            if (
              ((kTok.type.label === 'name' && kTok.value === 'authTagLength') ||
                (kTok.type.label === 'string' && kTok.value === 'authTagLength')) &&
              optToks[j + 1].type.label === ':' &&
              optToks[j + 2].type.label === 'num' &&
              optToks[j + 2].value < 16
            ) {
              add('42', kTok.loc.start.line, MSG_SHORT_AUTH_TAG, DETAIL_42);
            }
          }
        }
        if (fnName === 'createCipheriv' && isStaticIvTokens(args[2])) {
          add('42', callLine, MSG_STATIC_AEAD_IV, DETAIL_42);
        }
        const binding = {
          name: targetVar || null,
          kind: fnName === 'createCipheriv' ? 'cipher' : 'decipher',
          isGcmSiv: GCM_SIV_ALG_RE.test(alg),
          line: callLine,
          aadCalls: 0,
          hasUpdate: false,
          hasFinal: false,
          hasSetAuthTag: false,
        };
        aeadBindings.push(binding);
        if (targetVar) declareHere(targetVar, binding);
        if (closeIdx !== -1) chainTargets.set(closeIdx, binding);
      } else if (targetVar) {
        declareHere(targetVar, null);
      }
      continue;
    }

    // Any other call expression clears a pending assignment to non-AEAD so earlier bindings are shadowed.
    if (label === '(' && pendingAssign) {
      clearPendingToNonAead();
    }

    if (
      label === 'name' &&
      (tok.value === 'setAAD' || tok.value === 'update' || tok.value === 'final' || tok.value === 'setAuthTag') &&
      prev?.type.label === '.' &&
      next?.type.label === '('
    ) {
      let binding = null;
      if (i >= 2 && tokens[i - 2].type.label === ')') {
        binding = chainTargets.get(i - 2) || null;
      } else if (i >= 2 && tokens[i - 2].type.label === 'name') {
        binding = lookupActive(tokens[i - 2].value);
      }
      const { args, closeIdx } = readCallArgs(i + 1, 64);
      if (tok.value === 'setAAD') {
        if (binding) {
          binding.aadCalls++;
          if (binding.isGcmSiv) {
            if (isZeroLengthAadTokens(args[0])) {
              add('42', tok.loc.start.line, MSG_GCMSIV_EMPTY_AAD, DETAIL_42);
            }
            if (binding.aadCalls >= 2) {
              add('42', tok.loc.start.line, MSG_GCMSIV_MULTI_AAD, DETAIL_42);
            }
          }
        } else if (hasGcmSiv && isZeroLengthAadTokens(args[0])) {
          add('42', tok.loc.start.line, MSG_GCMSIV_EMPTY_AAD, DETAIL_42);
        }
      } else if (binding) {
        if (tok.value === 'update') binding.hasUpdate = true;
        else if (tok.value === 'final') binding.hasFinal = true;
        else if (tok.value === 'setAuthTag') binding.hasSetAuthTag = true;
      }
      // Record chain continuation WITHOUT advancing `i` so nested calls like c.update(d.update(ct)) are visited!
      if (binding && closeIdx !== -1) {
        chainTargets.set(closeIdx, binding);
      }
    }
  }

  for (const b of aeadBindings) {
    if (b.kind !== 'decipher') continue;
    if (b.hasUpdate && !b.hasFinal) {
      add('42', b.line, MSG_AEAD_NO_FINAL, DETAIL_42);
    } else if (b.hasFinal && !b.hasSetAuthTag) {
      add('42', b.line, MSG_AEAD_NO_SET_AUTH_TAG, DETAIL_42);
    }
  }
}

// Narrow linear fallback for TypeScript files where Acorn cannot parse type annotations.
// Controls 50-55 shared line checks, run on comment-stripped JS/TS lines from both the AST
// path (inspectJsPqcAst) and the parse-failure fallback (inspectJsPqcFallback).
function inspectJsPqcControls50to55(codeLines, add) {
  const fullCode = codeLines.join('\n');
  const hasMlKemKem = MLKEM_KEM_ID_RE.test(fullCode);
  for (let i = 0; i < codeLines.length; i++) {
    const lineText = codeLines[i];
    const line = i + 1;
    if (CNSA2_HIGH_VALUE_RE.test(lineText) && MID_TIER_PQC_RE.test(lineText)) {
      add('50', line, MSG_CNSA2_MID_TIER, DETAIL_50);
    }
    if (COMPOSITE_OID_RE.test(lineText) || COMPOSITE_MLDSA_RE.test(lineText)) {
      add('51', line, MSG_COMPOSITE_MLDSA, DETAIL_51);
    }
    if (DHKEM_ONLY_RE.test(lineText) && !hasMlKemKem) {
      add('52', line, MSG_HPKE_DHKEM_ONLY, DETAIL_52);
    }
    if (CLASSICAL_FALLBACK_RE.test(lineText)) {
      add('54', line, MSG_CLASSICAL_FALLBACK, DETAIL_54);
    }
    const slh = SLH_LARGE_PARAM_RE.exec(lineText);
    if (slh) {
      add('55', line, slhLargeSignatureMessage(slh[1] + slh[2]), DETAIL_55);
    }
    // SSH key-exchange lists inside JS/TS (ssh2 algorithms.kex or a KexAlgorithms string).
    if (/\bKexAlgorithms\b/i.test(lineText) || /\bkex\s*:/.test(lineText)) {
      const parsed = parseSshKexTokens(lineText);
      if (!parsed.hasPq && parsed.hasClassical) add('53', line, MSG_SSH_CLASSICAL_KEX, DETAIL_53);
      if (parsed.hasWeakDh) add('53', line, MSG_SSH_WEAK_DH, DETAIL_53);
    }
  }
}

// Controls 57-61 (v0.18.0): shared linear-time checks invoked from AST and non-AST
// fallback paths, like controls 50-55. File-level PQ evidence (an ML-KEM group or a
// release signature check anywhere in the file) suppresses the per-line warnings, so a
// file that actually configures the PQ path stays clean.
function inspectJsPqcControls57to61(codeLines, add) {
  const fullCode = codeLines.join('\n');
  const hasMlKem = MLKEM_GROUP_RE.test(fullCode) || ML_KEM_ALG_RE.test(fullCode);
  const hasBackupTool = BACKUP_TOOL_RE.test(fullCode);
  const hasReleaseSigVerify = RELEASE_SIG_VERIFY_RE.test(fullCode);
  let reportedBackupNoPq = false;
  let reportedDownload = false;
  let reportedHashOnly = false;
  for (let i = 0; i < codeLines.length; i++) {
    const lineText = codeLines[i];
    const line = i + 1;
    if (BACKUP_TOOL_RE.test(lineText)) {
      if (BACKUP_CLASSICAL_WRAP_RE.test(lineText)) {
        add('57', line, MSG_BACKUP_CLASSICAL_WRAP, DETAIL_57);
      } else if (!hasMlKem && !reportedBackupNoPq) {
        reportedBackupNoPq = true;
        add('57', line, MSG_BACKUP_NO_PQ_WRAP, DETAIL_57);
      }
    } else if (hasBackupTool && BACKUP_CLASSICAL_WRAP_RE.test(lineText)) {
      add('57', line, MSG_BACKUP_CLASSICAL_WRAP, DETAIL_57);
    }
    if (!hasReleaseSigVerify && !reportedDownload && RELEASE_ARTIFACT_DOWNLOAD_RE.test(lineText)) {
      reportedDownload = true;
      add('58', line, MSG_UNSIGNED_RELEASE_ARTIFACT, DETAIL_58);
    }
    if (!hasReleaseSigVerify && !reportedHashOnly && RELEASE_HASH_ONLY_RE.test(lineText)) {
      reportedHashOnly = true;
      add('58', line, MSG_HASH_ONLY_RELEASE, DETAIL_58);
    }
    if (!hasMlKem && isQuicOrDnsTransport(codeLines, i)) {
      add('59', line, MSG_QUIC_CLASSICAL_ONLY, DETAIL_59);
    }
    if (!hasMlKem && IPSEC_MARKER_RE.test(lineText) && IPSEC_CLASSICAL_DH_RE.test(lineText)) {
      add('60', line, MSG_IPSEC_CLASSICAL_DH, DETAIL_60);
    }
    if (HNDL_MARKER_RE.test(lineText)) {
      add('61', line, MSG_HNDL_INVENTORY, DETAIL_61);
    }
  }
}

// Controls 62-66 (v0.20.0): shared linear-time checks invoked from AST and non-AST
// fallback paths, like controls 57-61. File-level evidence (an ML-KEM hybrid group,
// a session binding marker, a watchlist registry) suppresses the per-line warnings.
function inspectJsPqcControls62to66(codeLines, add) {
  const fullCode = codeLines.join('\n');
  const hasMlKem = MLKEM_GROUP_RE.test(fullCode) || ML_KEM_ALG_RE.test(fullCode);
  const hasSessionBinding = SESSION_BINDING_RE.test(fullCode);
  const hasMultiContext = MULTI_CONTEXT_RE.test(fullCode);
  const hasReplayGuard = REPLAY_GUARD_RE.test(fullCode);
  const hasMlDsaSigalg = MLDSA_SIGALG_RE.test(fullCode);
  const hasFormalEvidence = FORMAL_EVIDENCE_RE.test(fullCode);
  const hasWatchlistRegistry = WATCHLIST_REGISTRY_RE.test(fullCode);
  const hasKeyRotation = KEY_ROTATION_RE.test(fullCode);
  const hasOnlyClassicalKem = DHKEM_ONLY_RE.test(fullCode) && !MLKEM_KEM_ID_RE.test(fullCode);
  let reportedUnbound = false;
  let reportedPsk = false;
  let reportedEarlyData = false;
  let reportedSigalgs = false;
  let reportedEchKem = false;
  let reportedEchKey = false;
  let reportedFormalClaim = false;
  let reportedWatchlist = false;
  for (let i = 0; i < codeLines.length; i++) {
    const lineText = codeLines[i];
    const line = i + 1;
    if (
      !reportedUnbound &&
      SESSION_CACHE_HOOK_RE.test(lineText) &&
      hasMultiContext &&
      !hasSessionBinding
    ) {
      reportedUnbound = true;
      add('62', line, MSG_SESSION_RESUMPTION_UNBOUND, DETAIL_62);
    }
    if (!reportedPsk && PSK_RESUMPTION_RE.test(lineText) && !hasMlKem) {
      reportedPsk = true;
      add('62', line, MSG_PSK_CLASSICAL_ONLY, DETAIL_62);
    }
    if (!reportedEarlyData && TLS_EARLY_DATA_RE.test(lineText) && !hasReplayGuard) {
      reportedEarlyData = true;
      add('62', line, MSG_TLS_EARLY_DATA_REPLAY, DETAIL_62);
    }
    if (
      !reportedSigalgs &&
      SIGALGS_KEY_RE.test(lineText) &&
      CLASSICAL_SIGALG_RE.test(lineText) &&
      !hasMlDsaSigalg
    ) {
      reportedSigalgs = true;
      add('63', line, MSG_SIGALGS_CLASSICAL_ONLY, DETAIL_63);
    }
    if (ECH_MARKER_RE.test(lineText)) {
      if (!reportedEchKem && hasOnlyClassicalKem) {
        reportedEchKem = true;
        add('64', line, MSG_ECH_CLASSICAL_KEM, DETAIL_64);
      }
      if (!reportedEchKey && ECH_STATIC_KEY_RE.test(lineText) && !hasKeyRotation) {
        reportedEchKey = true;
        add('64', line, MSG_ECH_STATIC_KEY, DETAIL_64);
      }
    }
    if (ECH_PLAINTEXT_FALLBACK_RE.test(lineText)) {
      add('64', line, MSG_ECH_PLAINTEXT_FALLBACK, DETAIL_64);
    }
    if (!reportedFormalClaim && FORMAL_CLAIM_RE.test(lineText) && !hasFormalEvidence) {
      reportedFormalClaim = true;
      add('65', line, MSG_FORMAL_CLAIM_NO_EVIDENCE, DETAIL_65);
    }
    if (UNFINISHED_PROOF_RE.test(lineText) && FORMAL_CONTEXT_RE.test(lineText)) {
      add('65', line, MSG_UNFINISHED_PROOF, DETAIL_65);
    }
    if (WATCHLIST_ACTIVATION_RE.test(lineText)) {
      add('66', line, MSG_WATCHLIST_ACTIVATION, DETAIL_66);
    } else if (!reportedWatchlist && WATCHLIST_ALG_RE.test(lineText) && !hasWatchlistRegistry) {
      reportedWatchlist = true;
      add('66', line, MSG_WATCHLIST_UNREGISTERED, DETAIL_66);
    }
  }
}

// Controls 67-68 (v0.21.0) plus control 36 Dec-CVE patterns: shared linear-time
// checks invoked from AST and non-AST fallback paths, like controls 62-66.
function inspectJsPqcControls67to68(codeLines, add) {
  const fullCode = codeLines.join('\n');
  const hasDecapEvidence = DECAP_EVIDENCE_RE.test(fullCode);
  const hasRequestCert = REQUEST_CERT_RE.test(fullCode);
  const hasRejectUnauthFalse = REJECT_UNAUTH_FALSE_RE.test(fullCode);
  const hasTls13Min = TLS13_MIN_RE.test(fullCode);
  const hasDnsContext = DNS_CONTEXT_RE.test(fullCode);
  let reportedPureJs = false;
  let reportedUnsafeFlag = false;
  let reportedReencryptEq = false;
  let reportedDnssecDisabled = false;
  let reportedDnssecClassical = false;
  let reportedTcpFallback = false;
  let reportedAuthorized = false;
  let reportedServername = false;
  let reportedMtcProofOff = false;
  let reportedMtcNoCosigner = false;
  let reportedMtcStandalone = false;
  let reportedFalconSign = false;
  let reportedWatchlistOid = false;
  let reportedXwingGroup = false;
  const hasMtc = MTC_MARKER_RE.test(fullCode);
  const hasCosigner = MTC_COSIGNER_RE.test(fullCode);
  const blindingAxes = getBlindingAxes(fullCode);
  const hasAllBlindingAxes = blindingAxes['ntt-blinding'] && blindingAxes['crt-blinding'] && blindingAxes['fault-detection'];
  const nonNativeMlkem = NON_NATIVE_MLKEM_IMPL_RE.test(fullCode) && /\b(?:ml-?kem|mlkem|kyber|encapsulat\w*)\b/i.test(fullCode);
  const hasMlkemContext = /\b(?:ml-?kem|mlkem|kyber|encapsulat\w*)\b/i.test(fullCode);
  const hasShuffleMarker = SHUFFLE_MARKER_RE.test(fullCode);
  const hasKeccakIntegrity = KECCAK_INTEGRITY_MARKER_RE.test(fullCode);
  const hasStructuredRobustCt = /\bctEvidence\b[\s\S]{0,200}?\bgrade\s*:\s*['"]robust['"]/i.test(fullCode);
  let reportedBlindingNeeds = false;
  let reportedShuffle = false;
  let reportedKeccak = false;
  for (let i = 0; i < codeLines.length; i++) {
    const lineText = codeLines[i];
    const line = i + 1;
    if (!reportedPureJs && PURE_JS_MLKEM_PKG_RE.test(lineText)) {
      reportedPureJs = true;
      add('67', line, MSG_PURE_JS_MLKEM, DETAIL_67);
    }
    if (!reportedBlindingNeeds && nonNativeMlkem && !hasAllBlindingAxes && NON_NATIVE_MLKEM_IMPL_RE.test(lineText)) {
      reportedBlindingNeeds = true;
      add('67', line, MSG_BLINDING_NEEDS_ANALYSIS, DETAIL_67);
    }
    if (
      !reportedShuffle &&
      hasShuffleMarker &&
      hasMlkemContext &&
      !blindingAxes['ntt-blinding'] &&
      !blindingAxes['crt-blinding'] &&
      !hasStructuredRobustCt &&
      SHUFFLE_MARKER_RE.test(lineText)
    ) {
      reportedShuffle = true;
      add('67', line, MSG_SHUFFLE_ONLY, DETAIL_67);
      add('41', line, MSG_SHUFFLE_ONLY, DETAIL_41);
    }
    if (!reportedKeccak && !hasKeccakIntegrity && KECCAK_SOFTWARE_IMPL_RE.test(lineText)) {
      reportedKeccak = true;
      add('67', line, MSG_KECCAK_FAULT, DETAIL_67);
      add('73', line, MSG_KECCAK_FAULT, DETAIL_73);
    }
    if (!reportedUnsafeFlag && DECAP_UNSAFE_FLAG_RE.test(lineText)) {
      reportedUnsafeFlag = true;
      add('67', line, MSG_DECAP_UNSAFE_FLAG, DETAIL_67);
    }
    if (!reportedReencryptEq && !hasDecapEvidence && REENCRYPT_EQ_RE.test(lineText)) {
      reportedReencryptEq = true;
      add('67', line, MSG_REENCRYPT_EQ, DETAIL_67);
    }
    if (!reportedDnssecDisabled && DNSSEC_DISABLED_RE.test(lineText)) {
      reportedDnssecDisabled = true;
      add('68', line, MSG_DNSSEC_DISABLED, DETAIL_68);
    }
    if (
      !reportedDnssecClassical &&
      DNSSEC_ALG_LIST_RE.test(lineText) &&
      DNSSEC_CLASSICAL_ALG_RE.test(lineText) &&
      !DNSSEC_PQ_ALG_RE.test(lineText)
    ) {
      reportedDnssecClassical = true;
      add('68', line, MSG_DNSSEC_CLASSICAL_ONLY, DETAIL_68);
    }
    if (!reportedTcpFallback && hasDnsContext && DNS_TCP_FALLBACK_OFF_RE.test(lineText)) {
      reportedTcpFallback = true;
      add('68', line, MSG_DNS_TCP_FALLBACK_OFF, DETAIL_68);
    }
    if (
      !reportedAuthorized &&
      SOCKET_AUTHORIZED_RE.test(lineText) &&
      hasRequestCert &&
      hasRejectUnauthFalse &&
      !hasTls13Min
    ) {
      reportedAuthorized = true;
      add('36', line, MSG_SOCKET_AUTHORIZED_STALE, DETAIL_36);
    }
    if (!reportedServername && SERVERNAME_IPV6_RE.test(lineText)) {
      reportedServername = true;
      add('36', line, MSG_SERVERNAME_IPV6, DETAIL_36);
    }
    if (!reportedMtcProofOff && MTC_PROOF_OFF_RE.test(lineText)) {
      reportedMtcProofOff = true;
      add('69', line, MSG_MTC_PROOF_OFF, DETAIL_69);
    }
    if (!reportedMtcNoCosigner && hasMtc && !hasCosigner && MTC_MARKER_RE.test(lineText)) {
      reportedMtcNoCosigner = true;
      add('69', line, MSG_MTC_NO_COSIGNER, DETAIL_69);
    }
    if (!reportedMtcStandalone && MTC_STANDALONE_CLASSICAL_RE.test(lineText)) {
      reportedMtcStandalone = true;
      add('69', line, MSG_MTC_STANDALONE_CLASSICAL, DETAIL_69);
    }
    if (!reportedFalconSign && !hasDecapEvidence && FALCON_SIGN_RE.test(lineText)) {
      reportedFalconSign = true;
      add('66', line, MSG_FALCON_ONLINE_SIGN, DETAIL_66);
    }
    if (!reportedWatchlistOid && WATCHLIST_OID_RE.test(lineText)) {
      reportedWatchlistOid = true;
      add('66', line, MSG_WATCHLIST_OID_HARDCODED, DETAIL_66);
    }
    if (!reportedXwingGroup && XWING_TLS_GROUP_RE.test(lineText)) {
      reportedXwingGroup = true;
      add('47', line, MSG_XWING_TLS_GROUP, DETAIL_47);
    }
  }
}

// v0.27.0 node-postgres options that the version floor does not cover: libpq channel_binding /
// require_auth (brianc/node-postgres#3746, open as of 2026-12-10 — no released pg enforces them),
// the SCRAM server-first iteration cap scramMaxIterations (#3655 / #3677, default 100000, in 8.21.0),
// and the prefer-only deprecated enableChannelBinding flag. Called from both AST and fallback paths.
function inspectPgChannelScramOptions(codeLines, fullCode, report) {
  const findLine = (re) => {
    for (let i = 0; i < codeLines.length; i++) if (re.test(codeLines[i])) return i + 1;
    return 0;
  };
  const add = (control, line, message, detail) => report(control, line || 1, message, detail);
  const cbValues = [];
  for (const m of fullCode.matchAll(/\bchannel_binding\b\s*[:=]\s*['"`]?([A-Za-z_-]{1,32})['"`]?/g)) cbValues.push(m[1].toLowerCase());
  for (const m of fullCode.matchAll(/[?&]channel_binding=([A-Za-z_-]{1,32})/gi)) cbValues.push(m[1].toLowerCase());
  for (const m of fullCode.matchAll(/\bPGCHANNELBINDING\s*[:=]\s*['"`]?([A-Za-z_-]{1,32})['"`]?/g)) cbValues.push(m[1].toLowerCase());
  const requireAuthValues = [];
  for (const m of fullCode.matchAll(/\brequire_auth\b\s*[:=]\s*['"`]([^'"`\r\n]{1,200})['"`]/g)) requireAuthValues.push(m[1]);
  for (const m of fullCode.matchAll(/[?&]require_auth=([^&#\s'"`]{1,200})/gi)) requireAuthValues.push(m[1]);
  for (const m of fullCode.matchAll(/\bPGREQUIREAUTH\s*[:=]\s*['"`]?([^\s'"`]{1,200})/g)) requireAuthValues.push(m[1]);
  const scramValues = [];
  for (const m of fullCode.matchAll(/\bscramMaxIterations\b\s*[:=]\s*(\d{1,9})/g)) scramValues.push(Number(m[1]));
  for (const m of fullCode.matchAll(/[?&]scramMaxIterations=(\d{1,9})/gi)) scramValues.push(Number(m[1]));
  const hasChannelBinding = cbValues.length > 0 || /\bchannel_binding\b/.test(fullCode) || /\bPGCHANNELBINDING\b/.test(fullCode);
  const hasRequireAuth = requireAuthValues.length > 0 || /\brequire_auth\b/.test(fullCode) || /\bPGREQUIREAUTH\b/.test(fullCode);
  const hasRequire = cbValues.includes('require');
  const sslWeakRe = /\bssl\s*:\s*false\b|\bsslmode\s*[:=]\s*['"`]?(?:disable|allow|prefer)\b|[?&]sslmode=(?:disable|allow|prefer)\b|\bPGSSLMODE\s*[:=]\s*['"`]?(?:disable|allow|prefer)\b/i;
  const cbLineRe = /\bchannel_binding\b|\bPGCHANNELBINDING\b|[?&]channel_binding=/i;
  const raLineRe = /\brequire_auth\b|\bPGREQUIREAUTH\b|[?&]require_auth=/i;

  if (hasRequire && sslWeakRe.test(fullCode)) {
    add('40', findLine(sslWeakRe) || findLine(cbLineRe), MSG_CHANNEL_BINDING_NO_SSL, DETAIL_40);
  }
  let requireAuthOk = null;
  const requireAuthLine = requireAuthValues.length ? findLine(raLineRe) : 0;
  for (const rawValue of requireAuthValues) {
    let value = rawValue.trim();
    try {
      value = decodeURIComponent(value);
    } catch {
      // keep raw tokens when percent-decoding fails
    }
    const tokens = value.split(/[,\s]+/).filter(Boolean);
    const blocklistMode = tokens.length > 0 && tokens.every((t) => t.startsWith('!'));
    const blocked = tokens.filter((t) => t.startsWith('!')).map((t) => t.slice(1).toLowerCase());
    const allowed = tokens.filter((t) => !t.startsWith('!')).map((t) => t.toLowerCase());
    let bad;
    let scramOk;
    if (blocklistMode) {
      bad = !blocked.includes('password') || !blocked.includes('md5') || blocked.includes('scram-sha-256');
      scramOk = !blocked.includes('scram-sha-256');
    } else {
      bad = allowed.some((t) => t === 'password' || t === 'md5' || t === '*');
      scramOk = allowed.includes('scram-sha-256');
    }
    if (requireAuthOk === null) requireAuthOk = true;
    if (bad) {
      add('40', requireAuthLine, MSG_REQUIRE_AUTH_WEAK, DETAIL_40);
      requireAuthOk = false;
    } else if (!scramOk) {
      requireAuthOk = false;
    }
  }
  if (hasRequire && !hasRequireAuth) {
    add('40', findLine(cbLineRe), MSG_CHANNEL_BINDING_REQUIRE_AUTH, DETAIL_40);
  } else if (hasRequire && requireAuthOk === false) {
    add('40', findLine(raLineRe) || findLine(cbLineRe), MSG_REQUIRE_AUTH_WEAK, DETAIL_40);
  }
  const usesPg = /\bfrom\s+['"]pg['"]|require\s*\(\s*['"]pg['"]\s*\)|\bnew\s+(?:Pool|Client)\b|\bpg\.(?:Pool|Client|connect)\b/.test(fullCode);
  const supportEvidence = /\b(?:pgPr3746|nodePostgresPr3746|channelBindingSupport\s*:\s*true|patchedPg)\b/.test(fullCode);
  if ((hasChannelBinding || hasRequireAuth) && usesPg && !supportEvidence) {
    add('40', findLine(cbLineRe) || findLine(raLineRe), MSG_PG_CHANNEL_BINDING_UNSUPPORTED, DETAIL_40);
  }
  if (scramValues.some((v) => v === 0)) {
    add('40', findLine(/\bscramMaxIterations\b|[?&]scramMaxIterations=/i), MSG_SCRAM_MAX_OFF, DETAIL_40);
  } else if (scramValues.some((v) => v > 100000)) {
    add('40', findLine(/\bscramMaxIterations\b|[?&]scramMaxIterations=/i), MSG_SCRAM_MAX_HIGH, DETAIL_40);
  }
}

// Controls 72-73 (v0.23.0): shared linear-time checks invoked from both JS AST and TS fallback paths.
function inspectJsPqcControls72to73(codeLines, add) {
  const fullCode = codeLines.join('\n');
  const hasDirAuth = KEM_DIR_AUTH_GUARD_RE.test(fullCode);
  const hasKeypairCheck = KEM_KEYPAIR_CHECK_RE.test(fullCode);
  const hasDraftNote = DRAFT_STATUS_NOTE_RE.test(fullCode);
  const hasFaultGuard = MLDSA_FAULT_GUARD_RE.test(fullCode);
  const hasFillZero = /\.fill\s*\(\s*0\s*\)|wipeBuffers\s*\(/.test(fullCode);
  const hasPqcAlgContext = PQC_KEY_TYPE_RE.test(fullCode) || /\b(?:ml-?kem|ml-?dsa|slh-?dsa)\b/i.test(fullCode);
  const hasMlDsaSignContext =
    hasPqcAlgContext || MLDSA_SIGN_CONTEXT_RE.test(fullCode) || /\bsignPq(?:Async)?\b|\bverifyAfterSign\b/i.test(fullCode);
  let reportedDir = false;
  let reportedKeypair = false;
  let reportedDraft = false;
  let reportedDet = false;
  let reportedHint = false;
  let reportedPureJsDsa = false;
  let reportedNoWipe = false;
  let reportedRejection = false;
  let reportedCtNeeds = false;
  const hasConstantTimeEvidence = MLDSA_CONSTANT_TIME_EVIDENCE_RE.test(fullCode);
  const hasNativeDelegation = MLDSA_NATIVE_DELEGATION_RE.test(fullCode);
  const hasStructuredCtEvidence = MLDSA_STRUCTURED_CT_EVIDENCE_RE.test(fullCode);

  for (let i = 0; i < codeLines.length; i++) {
    const lineText = codeLines[i];
    const line = i + 1;
    if (!reportedDir && !hasDirAuth && KEM_DIR_UPLOAD_RE.test(lineText)) {
      reportedDir = true;
      add('72', line, MSG_KEM_DIR_UNAUTH, DETAIL_72);
    }
    if (!reportedKeypair && !hasKeypairCheck && KEM_KEYPAIR_LOOKUP_RE.test(lineText)) {
      reportedKeypair = true;
      add('72', line, MSG_KEM_KEYPAIR_UNVERIFIED, DETAIL_72);
    }
    if (!reportedDraft && !hasDraftNote && PQ_JWE_COMPOSITE_DRAFT_RE.test(lineText)) {
      reportedDraft = true;
      add('72', line, MSG_DRAFT_COMPOSITE_KEM_JWE, DETAIL_72);
    }
    if (
      !reportedDet &&
      !hasFaultGuard &&
      (MLDSA_EXPLICIT_DETERMINISTIC_RE.test(lineText) ||
        (hasMlDsaSignContext && MLDSA_GENERIC_DETERMINISTIC_RE.test(lineText)))
    ) {
      reportedDet = true;
      add('73', line, MSG_MLDSA_DETERMINISTIC, DETAIL_73);
    }
    if (!reportedHint && MLDSA_HINT_SKIP_RE.test(lineText)) {
      reportedHint = true;
      add('73', line, MSG_MLDSA_HINT_SKIP, DETAIL_73);
    }
    if (!reportedPureJsDsa && PURE_JS_MLDSA_PKG_RE.test(lineText)) {
      reportedPureJsDsa = true;
      add('73', line, MSG_PURE_JS_MLDSA, DETAIL_73);
    }
    if (!reportedRejection && !hasConstantTimeEvidence && !hasNativeDelegation && MLDSA_REJECTION_SAMPLING_RE.test(lineText)) {
      reportedRejection = true;
      add('73', line, MSG_MLDSA_REJECTION_TIMING, DETAIL_73);
    }
    if (!reportedNoWipe && hasPqcAlgContext && !hasFillZero && PQC_SECRET_EXPORT_RE.test(lineText)) {
      reportedNoWipe = true;
      add('73', line, MSG_PQC_SECRET_NO_WIPE, DETAIL_73);
    }
    // CT-KAT default-deny: a constant-time claim or pure-JS ML-DSA needs a structured grade;
    // a bare dudect/ct-verif word or PASS is needs-analysis, never a pass.
    if (
      !reportedCtNeeds &&
      ((hasMlDsaSignContext && hasConstantTimeEvidence && !hasStructuredCtEvidence && (MLDSA_CONSTANT_TIME_EVIDENCE_RE.test(lineText) || i === 0)) ||
        (PURE_JS_MLDSA_PKG_RE.test(lineText) && !hasStructuredCtEvidence))
    ) {
      reportedCtNeeds = true;
      add('73', line, MSG_CT_NEEDS_ANALYSIS, DETAIL_73);
    }
  }
}

// v0.33.0 / v0.35.0: RFC 9864 polymorphic EdDSA guard (control 43), NIST SP 800-232 Ascon boundary
// awareness (control 46), KEMTLS experimental draft watchlist (control 66), and 2026-12-30 USG PQC
// Joint Statement immediate-mitigation / rapid-transition checks (controls 50/54). Shared by AST and TS fallback.
function inspectJsPqcV033(codeLines, add) {
  const fullCode = codeLines.join('\n');
  const hasPqJwtCtx = RFC9864_PQ_CONTEXT_RE.test(fullCode);
  const hasAsconBoundary = SP800232_BOUNDARY_NOTE_RE.test(fullCode);
  const hasKemtlsGuard = KEMTLS_WATCHLIST_GUARD_RE.test(fullCode);
  const hasZkContext = USG_ZK_CONTEXT_RE.test(fullCode);
  const hasTrustAnchorCtx = USG_TRUST_ANCHOR_CTX_RE.test(fullCode);
  const hasPqcSign = USG_PQC_SIGN_PRESENT_RE.test(fullCode);
  let reportedEdDsa = false;
  let reportedAscon = false;
  let reportedKemtls = false;
  let reportedDsa = false;
  let reportedPairing = false;
  let reportedAnchor = false;
  for (let i = 0; i < codeLines.length; i++) {
    const lineText = codeLines[i];
    const line = i + 1;
    if (!reportedEdDsa && hasPqJwtCtx && RFC9864_POLYMORPHIC_EDDSA_RE.test(lineText)) {
      reportedEdDsa = true;
      add('43', line, MSG_RFC9864_POLYMORPHIC_ALG, DETAIL_43);
    }
    if (!reportedAscon && !hasAsconBoundary && SP800232_ASCON_CONFIG_RE.test(lineText)) {
      reportedAscon = true;
      add('46', line, MSG_SP800232_ASCON, DETAIL_46);
    }
    if (!reportedKemtls && !hasKemtlsGuard && KEMTLS_EXPERIMENTAL_RE.test(lineText)) {
      reportedKemtls = true;
      add('66', line, MSG_KEMTLS_EXPERIMENTAL, DETAIL_66);
    }
    if (!reportedDsa && USG_IMMEDIATE_DSA_RE.test(lineText)) {
      reportedDsa = true;
      add('54', line, MSG_USG_DSA_IMMEDIATE, DETAIL_54);
    }
    if (!reportedPairing && !hasZkContext && USG_PAIRING_CURVE_RE.test(lineText)) {
      reportedPairing = true;
      add('54', line, MSG_USG_PAIRING_CURVE, DETAIL_54);
    }
    if (!reportedAnchor && hasTrustAnchorCtx && !hasPqcSign && USG_RAPID_TRANSITION_KEY_RE.test(lineText)) {
      reportedAnchor = true;
      add('50', line, MSG_USG_RAPID_TRANSITION_ANCHOR, DETAIL_50);
    }
  }
}

// Linear O(N) Acorn-token brace-scoped object scanner for fallback (TS/TSX/unparsable) mTLS renegotiation check.
// Uses tokensForReview(cleanText) for exact regex/string/template tokenization and exact 1-based line numbers
// without cross-object bleed or nested-object line drift.
function inspectFallbackObjectMtlsRenegotiation(cleanText, add) {
  const stack = [];
  let prev = null;
  let prev2 = null;
  let prev3 = null;
  let pendingMinVer = null;

  function propNameOf(tok) {
    if (!tok) return null;
    if ((tok.type.label === 'name' || tok.type.label === 'string') && typeof tok.value === 'string') {
      return tok.value;
    }
    return null;
  }

  for (const tok of tokensForReview(cleanText)) {
    const label = tok.type.label;
    if (pendingMinVer) {
      if (label === '`') {
        pendingMinVer.frame.minVerVal = pendingMinVer.value;
      }
      pendingMinVer = null;
    }

    if (label === '{' || label === '${') {
      stack.push({ requestCertTrueLine: 0, rejectUnauthFalse: false, minVerVal: null });
    } else if (label === '}') {
      const frame = stack.pop();
      if (frame && frame.requestCertTrueLine && frame.rejectUnauthFalse && frame.minVerVal !== 'TLSv1.3') {
        add('56', frame.requestCertTrueLine, MSG_MTLS_RENEGOTIATION, DETAIL_56);
      }
    } else if (stack.length > 0) {
      const frame = stack[stack.length - 1];
      if (prev?.type.label === ':') {
        const key = propNameOf(prev2);
        if (key === 'requestCert' && label === 'true') {
          frame.requestCertTrueLine = tok.loc ? tok.loc.start.line : 1;
        } else if (key === 'rejectUnauthorized' && label === 'false') {
          frame.rejectUnauthFalse = true;
        } else if (key === 'minVersion' && label === 'string' && typeof tok.value === 'string') {
          frame.minVerVal = tok.value;
        }
      } else if (
        label === 'template' &&
        typeof tok.value === 'string' &&
        prev?.type.label === '`' &&
        prev2?.type.label === ':' &&
        propNameOf(prev3) === 'minVersion'
      ) {
        pendingMinVer = { frame, value: tok.value };
      }
    }

    prev3 = prev2;
    prev2 = prev;
    prev = tok;
  }
}

// Control 56 (v0.17.0): shared linear-time checks invoked from AST and non-AST fallback paths.
// When `astHandled` is true, ObjectExpression (mTLS renegotiation + RFC 9846 minVersion) and
// LogicalExpression (composite OR-verify) are checked directly on the AST; fallback runs exact
// token-scoped / multi-line linear equivalents so JS, TS, JSX, and TSX have parity.
function inspectJsPqcControl56(codeLines, add, { astHandled = false, rawText = null } = {}) {
  const fullCode = codeLines.join('\n');
  const hasCompositeOrPqcSig =
    COMPOSITE_OID_RE.test(fullCode) ||
    COMPOSITE_MLDSA_RE.test(fullCode) ||
    ML_DSA_ALG_RE.test(fullCode) ||
    SLH_DSA_ALG_RE.test(fullCode);
  const hasPublicPemApi = /\b(?:createPublicKey|publicEncrypt|verify)\s*\(/.test(fullCode);
  const hasPrivatePemInFile = PRIVATE_PEM_BLOCK_RE.test(fullCode);
  let pemBlockKind = null; // 'public' | 'private' | null
  let pemHeaderLine = -1; // Proc-Type and DEK-Info follow each other; the first of them is reported.

  for (let i = 0; i < codeLines.length; i++) {
    const lineText = codeLines[i];
    const line = i + 1;
    if (RSA_PKCS1_PADDING_RE.test(lineText)) {
      add('56', line, MSG_RSA_PKCS1_PADDING, DETAIL_56);
    }

    const lineHasPublicBegin = PUBLIC_PEM_BLOCK_RE.test(lineText);
    const lineHasPrivateBegin = PRIVATE_PEM_BLOCK_RE.test(lineText);
    if (lineHasPublicBegin) pemBlockKind = 'public';
    else if (lineHasPrivateBegin) pemBlockKind = 'private';

    const noRegexLine = lineText.replace(REGEX_LITERAL_STRIP_RE, '$1 ');
    if (ENCRYPTED_PEM_HEADER_RE.test(noRegexLine)) {
      const isPublicContext =
        pemBlockKind === 'public' ||
        (pemBlockKind === null &&
          !lineHasPrivateBegin &&
          hasPublicPemApi &&
          !hasPrivatePemInFile &&
          /['"`]/.test(noRegexLine));
      if (isPublicContext) {
        // The second header of a block stands on the next line. A block that begins on this line is another one.
        if (lineHasPublicBegin || pemHeaderLine !== i) {
          add('56', line, MSG_ENCRYPTED_PUBLIC_PEM, DETAIL_56);
          add('45', line, MSG_ENCRYPTED_PUBLIC_PEM, DETAIL_45);
        }
        pemHeaderLine = line;
      }
    }
    if (END_PEM_BLOCK_RE.test(lineText)) pemBlockKind = null;

    if (!astHandled && LEGACY_TLS_MIN_RE.test(lineText)) {
      add('56', line, MSG_LEGACY_TLS_RFC9846, DETAIL_56);
    }
  }

  if (!astHandled) {
    inspectFallbackObjectMtlsRenegotiation(rawText !== null ? rawText : fullCode, add);
    if (hasCompositeOrPqcSig) {
      COMPOSITE_OR_VERIFY_FALLBACK_RE.lastIndex = 0;
      let cursor = 0;
      let lineNum = 1;
      let m;
      while ((m = COMPOSITE_OR_VERIFY_FALLBACK_RE.exec(fullCode)) !== null) {
        while (cursor < m.index) {
          if (fullCode.charCodeAt(cursor++) === 10) lineNum++;
        }
        add('56', lineNum, MSG_COMPOSITE_OR_VERIFY, DETAIL_56);
      }
    }
  }
}

// Split an SSH KexAlgorithms value (or a JS kex list) into added vs removed tokens. A token
// prefixed with '-' only removes an algorithm, so it must not count as "configured".
function parseSshKexTokens(value) {
  const added = [];
  const removed = [];
  for (const raw of String(value).split(/[,\s]+/)) {
    if (!raw) continue;
    if (raw.startsWith('-')) removed.push(raw.slice(1));
    else added.push(raw.replace(/^[-+^]/, ''));
  }
  return {
    hasPq: added.some((t) => SSH_KEX_PQ_RE.test(t)),
    hasClassical: added.some((t) => SSH_KEX_CLASSICAL_RE.test(t)),
    hasWeakDh: added.some((t) => /^diffie-hellman-group(?:1-sha1|14-sha1)$/i.test(t)),
    removed,
  };
}

// Control 53: OpenSSH client/server configuration (sshd_config / ssh_config).
function inspectSshPqc(lines, add) {
  let kexLine = 0;
  let kexVal = '';
  let warnWeakLine = 0;
  let warnWeakVal = '';
  for (let i = 0; i < lines.length; i++) {
    const stripped = stripConfigComment(lines[i], false).trim();
    if (!stripped) continue;
    const line = i + 1;
    const kv = /^(KexAlgorithms|HostKeyAlgorithms|WarnWeakCrypto)\s+(\S.*)$/i.exec(stripped);
    if (!kv) continue;
    const key = kv[1].toLowerCase();
    if (key === 'kexalgorithms') {
      kexLine = line;
      kexVal = kv[2].trim();
    } else if (key === 'warnweakcrypto') {
      warnWeakLine = line;
      warnWeakVal = kv[2].trim().toLowerCase();
    }
  }
  if (kexLine) {
    const parsed = parseSshKexTokens(kexVal);
    if (!parsed.hasPq && parsed.hasClassical) add('53', kexLine, MSG_SSH_CLASSICAL_KEX, DETAIL_53);
    if (parsed.hasWeakDh) add('53', kexLine, MSG_SSH_WEAK_DH, DETAIL_53);
  }
  if (warnWeakLine && /^(?:no|false|0)$/.test(warnWeakVal)) {
    add('53', warnWeakLine, MSG_SSH_WARN_WEAK_OFF, DETAIL_53);
  }
}

// Control 60 (v0.18.0): VPN/IPsec configuration (ipsec.conf / strongswan.conf /
// swanctl.conf). An ike/esp/proposals value with a classical-only DH/ECDH group and no
// ML-KEM hybrid KEX is a finding; a value that already names an ML-KEM group stays clean.
function inspectIpsecPqc(lines, add) {
  for (let i = 0; i < lines.length; i++) {
    const stripped = stripConfigComment(lines[i], false).trim();
    if (!stripped) continue;
    const kv = /^(?:ike|esp|proposals?)\s*=\s*(.+)$/is.exec(stripped);
    if (!kv) continue;
    const val = kv[1].trim();
    if (USG_IKE_DEPRECATED_DH_RE.test(val)) {
      add('60', i + 1, MSG_USG_IKE_DH_DEPRECATED, DETAIL_60);
    } else if (IPSEC_CLASSICAL_DH_RE.test(val) && !hasMlkemGroupToken(val) && !ML_KEM_ALG_RE.test(val)) {
      add('60', i + 1, MSG_IPSEC_CLASSICAL_DH, DETAIL_60);
    }
  }
}

function inspectJsPqcFallback(cleanText, filePath, add) {
  const codeLines = stripJsCommentsLinear(cleanText).split(/\r\n|\r|\n/);
  const fullCode = codeLines.join('\n');
  const hasKdf = /\b(?:hkdfSync|hkdf|createHash\s*\(\s*['"]sha3-|combineSecrets|pbkdf2)\b/i.test(fullCode);
  const hasFillZero = /\.fill\s*\(\s*0\s*\)/.test(fullCode);
  const hasSetAad = /\bsetAAD\s*\(/.test(fullCode);
  const hasAead = /\baes-256-gcm\b/i.test(fullCode) && hasSetAad;
  const hasMlOrSlhDsa = ML_DSA_ALG_RE.test(fullCode) || SLH_DSA_ALG_RE.test(fullCode);
  const hasSlhDsa = SLH_DSA_ALG_RE.test(fullCode);
  const hasAsyncSlhGuard = /\bpromisify\s*\(\s*(?:crypto\.)?sign\b|\bworker_threads\b/.test(fullCode);
  const hasAwsKemCmd = /\b(?:EncapsulateCommand|DecapsulateCommand)\b/.test(fullCode);
  const hasPqJwt = /\b(?:SignJWT|jwtVerify)\b/.test(fullCode) && /\bML-DSA-(?:44|65|87)\b/i.test(fullCode);
  const hasJwtAlgorithmsOpt = /\balgorithms\s*:/.test(fullCode);
  const hasEcdhPqcFallback = MLKEM_GROUP_RE.test(fullCode);
  const hasPqcOrEdCert = /(?:ml-?dsa|ed25519)/i.test(fullCode);
  const hasTlsExporter = /\b(?:tls-exporter|exportKeyingMaterial)\b/i.test(fullCode);
  const hasPqcConfig = MLKEM_GROUP_RE.test(fullCode);
  const hasGroupOption = /\b(?:ecdhCurve|ssl_groups|sslGroups)\b/.test(fullCode);
  const hasGroupProof = GROUP_PROOF_RE.test(fullCode);
  let reportedWebCryptoOnce = false;
  let reportedSslmodeWindow = false;
  let reportedCaAlias = false;
  let reportedOverwriteTrap = false;
  let reportedZeroize = false;

  inspectTsAeadTokens(cleanText, fullCode, add);
  inspectJsPqcControls50to55(codeLines, add);
  inspectJsPqcControl56(codeLines, add, { rawText: cleanText });
  inspectJsPqcControls57to61(codeLines, add);
  inspectJsPqcControls62to66(codeLines, add);
  inspectJsPqcControls67to68(codeLines, add);
  inspectJsPqcControls72to73(codeLines, add);
  inspectJsPqcV033(codeLines, add);
  inspectPgChannelScramOptions(codeLines, fullCode, add);

  if (URI_SSL_PARAM_RE.test(fullCode) && /\bssl\s*:\s*\{/.test(fullCode)) {
    const at = fullCode.indexOf('{', fullCode.indexOf('connectionString') === -1 ? 0 : fullCode.indexOf('connectionString'));
    add(
      '39',
      fullCode.slice(0, Math.max(at, 0)).split(/\r\n|\r|\n/).length,
      'node-postgres connectionString contains SSL query parameters alongside an explicit ssl object; pg silently overwrites the ssl object (dropping ecdhCurve/minVersion/ca). Remove SSL query params from connectionString.',
      DETAIL_39,
    );
    reportedOverwriteTrap = true;
  }

  for (let i = 0; i < codeLines.length; i++) {
    const lineText = codeLines[i];
    const line = i + 1;

    if (SSLMODE_PROPERTY_RE.test(lineText) || WRAP_CA_ALIAS_RE.test(lineText)) {
      if (!reportedSslmodeWindow && SSLMODE_PROPERTY_RE.test(lineText)) {
        reportedSslmodeWindow = true;
        add('39', line, MSG_SSLMODE_RETRY_WINDOW, DETAIL_39);
      }
      if (!reportedCaAlias && WRAP_CA_ALIAS_RE.test(lineText)) {
        reportedCaAlias = true;
        add('40', line, MSG_WRAP_CA_ALIAS, DETAIL_40);
      }
    }

    if (KEM_COMBINER_RE.test(lineText)) {
      add('47', line, 'Hybrid KEM combiner site; confirm the approved combiner binds shared secrets, ciphertexts, both public keys, a domain separator and lengths (SP 800-227, RFC 9629), and zeroize after key derivation.', '하이브리드 KEM 컴바이너 도메인 분리 또는 상태 기반 해시 서명(HSS/XMSS) 표식');
    }
    if (STATEFUL_HBS_RE.test(lineText)) {
      add('47', line, 'State-based hash signature (HSS/XMSS) detected; reserve the one-time key index before signing and keep a single persistent signer so parallel workers, backups or restarts cannot reuse an index (RFC 9802, SP 800-208).', '하이브리드 KEM 컴바이너 도메인 분리 또는 상태 기반 해시 서명(HSS/XMSS) 표식');
    }
    if (PKCS12_PBMAC1_RE.test(lineText)) {
      add('48', line, 'PKCS#12 key bundle detected; prefer the RFC 9879 PBMAC1 MAC (PBKDF2/scrypt + HMAC-SHA-256 or stronger) and record any legacy PBE-SHA1-3DES tolerance.', 'PKCS#12 키 묶음 KDF 또는 CRL·OCSP 서명 계열 표식');
    }
    if (CRL_SIGNATURE_RE.test(lineText)) {
      add('48', line, 'CRL/OCSP signature path detected; record the revocation response signature family and nextUpdate freshness so revocation stays reachable after the certificate transition (RFC 9794 section 6).', 'PKCS#12 키 묶음 KDF 또는 CRL·OCSP 서명 계열 표식');
    }
    if (DRAFT_KYBER_GROUP_RE.test(lineText)) {
      add(
        '39',
        line,
        'Deprecated Kyber draft TLS group detected; migrate to finalized RFC 10024 hybrid groups (X25519MLKEM768 / SecP256r1MLKEM768).',
        DETAIL_39,
      );
    }
    const ecdhMatch = /\becdhCurve\s*:\s*['"`]([^'"`\r\n]{1,200})['"`]/.exec(lineText);
    if (ecdhMatch) {
      if (!hasMlkemGroupToken(ecdhMatch[1])) {
        add(
          '39',
          line,
          'TLS ecdhCurve omits RFC 10024 hybrid PQC groups; configure X25519MLKEM768:SecP256r1MLKEM768 on Node.js 24.8+/26.',
          DETAIL_39,
        );
      } else if (DEFAULT_GROUP_TOKEN_RE.test(ecdhMatch[1])) {
        add('39', line, MSG_DEFAULT_GROUP_DOWNGRADE, DETAIL_39);
      } else if (isStandaloneOnlyMlkemGroup(ecdhMatch[1])) {
        add('39', line, MSG_STANDALONE_MLKEM_GROUP, DETAIL_39);
      }
    }
    const ownGroupMatch = /\b(?:ssl_groups|groups|sslGroups)\b\s*[:=]\s*['"`]([^'"`\r\n]{1,200})['"`]/.exec(lineText);
    if (ownGroupMatch && isStandaloneOnlyMlkemGroup(ownGroupMatch[1])) {
      add('39', line, MSG_STANDALONE_MLKEM_GROUP, DETAIL_39);
    }
    if (hasEcdhPqcFallback && /\bminVersion\s*:\s*['"`](?:TLSv1(?:\.[012])?|SSLv[23])['"`]/i.test(lineText)) {
      add(
        '39',
        line,
        'TLS options configure PQC hybrid ecdhCurve while minVersion allows pre-TLS 1.3; enforce minVersion: "TLSv1.3".',
        DETAIL_39,
      );
    }
    if (/\bciphers\s*:\s*['"`][^'"`\r\n]{0,200}TLS_AES_128_(?:GCM|CCM)_SHA256/.test(lineText)) {
      add(
        '39',
        line,
        'TLS 1.3 ciphers explicitly permits 128-bit suite(s); prefer TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256.',
        DETAIL_39,
      );
    }
    if (/\benableChannelBinding\s*:\s*(?:true|false)\b/.test(lineText)) {
      add('40', line, MSG_ENABLE_CHANNEL_BINDING_DEPRECATED, DETAIL_40);
    }
    if (hasPqcOrEdCert && !hasTlsExporter && /\btls-server-end-point\b/i.test(lineText)) {
      add('40', line, MSG_RFC5929_PQC_CERT, DETAIL_40);
    }
    if (SSLMODE_RETRY_WINDOW_RE.test(lineText) || SSLMODE_PROPERTY_RE.test(lineText)) {
      add('39', line, MSG_SSLMODE_RETRY_WINDOW, DETAIL_39);
    }
    if (WRAP_CA_ALIAS_RE.test(lineText)) {
      add('40', line, MSG_WRAP_CA_ALIAS, DETAIL_40);
    }
    if (DRAFT_PQC_ALG_RE.test(lineText)) {
      add(
        '41',
        line,
        'Non-finalized or pre-FIPS PQC algorithm name detected (FN-DSA/Falcon/HQC/Dilithium/SPHINCS+); use finalized FIPS 203-205 names (ml-kem-*, ml-dsa-*, slh-dsa-*) for production baselines.',
        DETAIL_41,
      );
    }
    if (THIRD_PARTY_PQC_PKG_RE.test(lineText)) {
      add(
        '41',
        line,
        'Third-party PQC implementation (@noble/post-quantum or oqs-provider/liboqs) detected; prefer native Node.js 24.8+/26 OpenSSL 3.5 node:crypto for constant-time and FIPS 140-3 alignment.',
        DETAIL_41,
      );
    }
    if (/\b(?:createPublicKey|createPrivateKey)\s*\([^;\n]{0,160}format\s*:\s*['"]raw-(?:public|seed)['"][^;\n]{0,160}\btype\s*:/.test(lineText)) {
      add(
        '41',
        line,
        'Node.js raw-public/raw-seed key import requires asymmetricKeyType (not type); replace type with asymmetricKeyType.',
        DETAIL_41,
      );
    }
    if (/\b(?:encapsulate|decapsulate)\s*\(/.test(lineText)) {
      if (!hasFillZero && !reportedZeroize) {
        reportedZeroize = true;
        add(
          '41',
          line,
          'KEM encapsulate/decapsulate found without Buffer.fill(0) secret zeroization in this module; zeroize intermediate shared secrets and seeds in a finally block (NIST SP 800-227).',
          DETAIL_41,
        );
      }
      if (!hasKdf) {
        add(
          '41',
          line,
          'KEM encapsulate/decapsulate found without an approved KDF (HKDF / SHA-3 domain-separated combiner) in this module; derive symmetric keys via SP 800-56C / SP 800-227 instead of using raw shared secrets directly.',
          DETAIL_41,
        );
      }
    }
    const cipherMatch = /\bcreate(?:Cipher|Decipher)iv\s*\(\s*['"](aes-(?:128|192|256)-cbc|aes-128-(?:gcm|ccm)|des-ede3)['"]/i.exec(lineText);
    if (cipherMatch) {
      add('42', line, cipherPolicyMessage(cipherMatch[1]), DETAIL_42);
    }
    if (/\bcreateCipheriv\s*\(\s*['"`]aes-256-gcm['"`]/i.test(lineText) && !hasSetAad) {
      add(
        '42',
        line,
        'AES-256-GCM encryption detected without setAAD() binding; bind table|row_id|column|key_version in AAD to block cross-row ciphertext cut-and-paste attacks.',
        DETAIL_42,
      );
    }
    if (hasMlOrSlhDsa && /\b(?:sign|verify)\s*\(\s*['"](?:sha(?:256|384|512)|sha-?(?:256|384|512)|sha3-(?:256|384|512))['"]/i.test(lineText)) {
      add(
        '43',
        line,
        'Non-null hash algorithm passed to sign/verify alongside ML-DSA/SLH-DSA; Pure FIPS 204/205 requires null as the first argument.',
        DETAIL_43,
      );
    }
    if (hasMlOrSlhDsa && /\b(?:crypto\.)?(?:sign|verify)\s*\(\s*null\s*,/.test(lineText)) {
      const ctxLit = /\bcontext\s*:\s*(['"])([^'"\r\n]+)\1/.exec(lineText);
      if (ctxLit && Buffer.byteLength(ctxLit[2], 'utf8') > 255) {
        add(
          '43',
          line,
          'FIPS 204/205 signature context exceeds the 255-byte standard maximum.',
          DETAIL_43,
        );
      } else if (/\{[^{}\r\n]{0,200}\bkey\s*:[^{}\r\n]{0,200}\}/.test(lineText) && !/\bcontext\s*:/.test(lineText)) {
        add(
          '43',
          line,
          'ML-DSA/SLH-DSA sign/verify key options omit a domain-separation context string; supply a per-purpose context (<= 255 bytes) to block cross-protocol signature replay.',
          DETAIL_43,
        );
      }
    }
    if ((hasMlOrSlhDsa || hasPqJwt) && /\bjwtVerify\s*\(/.test(lineText) && !hasJwtAlgorithmsOpt) {
      add(
        '43',
        line,
        'jose jwtVerify on a PQ-JWT path omits an explicit algorithms allowlist; specify algorithms: ["ML-DSA-65"] to prevent algorithm downgrade.',
        DETAIL_43,
      );
    }
    if (hasPqJwt && /\bres\.cookie\s*\(|Set-Cookie/i.test(lineText)) {
      add(
        '43',
        line,
        'ML-DSA PQ-JWT (~4.8 KB) exceeds the RFC 6265 4,096 B browser cookie limit; use a 32 B opaque BFF session cookie or Authorization: Bearer header.',
        DETAIL_43,
      );
    }
    if (/\bKeyEncapsulationAlgorithm\b/.test(lineText)) {
      add(
        '44',
        line,
        'Invalid AWS KMS ML-KEM parameter KeyEncapsulationAlgorithm detected; the official AWS KMS Encapsulate/Decapsulate parameter is EncapsulationAlgorithm: "ML_KEM".',
        DETAIL_44,
      );
    }
    if (hasAwsKemCmd && /\bCiphertextBlob\b/.test(lineText)) {
      add(
        '44',
        line,
        'Invalid AWS KMS ML-KEM field CiphertextBlob detected; official AWS KMS Encapsulate/Decapsulate uses SharedSecretCiphertextBlob.',
        DETAIL_44,
      );
    }
    if (/\bDecapsulateCommand\b/.test(lineText) && !hasAead) {
      add(
        '44',
        line,
        'AWS KMS DecapsulateCommand detected without AEAD (aes-256-gcm + setAAD) key confirmation; FIPS 203 implicit rejection returns a pseudorandom 32 B SharedSecret on tampered ciphertexts without throwing.',
        DETAIL_44,
      );
    }
    if (/\bScheduleKeyDeletionCommand\b/.test(lineText)) {
      add(
        '44',
        line,
        'KMS ScheduleKeyDeletionCommand detected; verify retention exceeds the longest PostgreSQL physical backup and WAL/PITR archive window plus audit grace before retiring a KEK.',
        DETAIL_44,
      );
    }
    if (/\bgenerateKeyPairSync\s*\(\s*['"](?:ml-kem|ml-dsa|slh-dsa)/i.test(lineText)) {
      add(
        '45',
        line,
        'Synchronous PQC generateKeyPairSync detected; offload key generation via promisify(crypto.generateKeyPair) or worker_threads to avoid blocking the Node.js event loop.',
        DETAIL_45,
      );
    }
    if (/\bcreateHash\s*\(\s*['"](?:ml-kem|ml-dsa|slh-dsa)/i.test(lineText)) {
      add('41', line, MSG_PQC_DIGEST_ALG, DETAIL_41);
    }
    if (/\bsubtle\.(?:en|de)capsulate\s*\(/.test(lineText) && !reportedWebCryptoOnce) {
      reportedWebCryptoOnce = true;
      add('41', line, MSG_WC_ENCAPSULATE, DETAIL_41);
    }
    if (hasSlhDsa && /\b(?:crypto\.)?sign\s*\(\s*null\s*,/.test(lineText) && !hasAsyncSlhGuard) {
      add(
        '45',
        line,
        'Synchronous SLH-DSA signing (~250 ms/op) detected on the main thread; isolate SLH-DSA in dedicated worker_threads or an offline batch worker to prevent event-loop stalls.',
        DETAIL_45,
      );
    }
  }
  // A setting can span lines, so the whole text is read once and the line is counted along the way.
  let lineOfSetting = 1;
  let counted = 0;
  for (const m of fullCode.matchAll(GROUP_LIST_SETTING_RE)) {
    for (; counted < m.index; counted++) if (fullCode.charCodeAt(counted) === 10) lineOfSetting++;
    if (isClassicalOnlyGroupList(m[1])) add('49', lineOfSetting, MSG_PINNED_CLASSICAL_GROUPS, DETAIL_49);
  }
  const ownIdentityAt = ownIdentityCheckAt(fullCode);
  if (ownIdentityAt !== -1) add('40', lineAt(fullCode, ownIdentityAt), MSG_SKIP_CHAIN_VERIFICATION, DETAIL_40);
  if (hasPqcConfig && hasGroupOption && !hasGroupProof) {
    add('49', lineOfMatch(fullCode, MLKEM_GROUP_RE), MSG_GROUP_PROOF, DETAIL_49);
  }
}

function inspectJsPqcAst(ast, cleanText, add) {
  const fullCode = stripJsCommentsLinear(cleanText);
  const hasKdf = /\b(?:hkdfSync|hkdf|createHash\s*\(\s*['"]sha3-|combineSecrets|pbkdf2)\b/i.test(fullCode);
  const hasFillZero = /\.fill\s*\(\s*0\s*\)/.test(fullCode);
  const hasSetAad = /\bsetAAD\s*\(/.test(fullCode);
  const hasGcmSiv = /\baes-(?:128|192|256)-gcm-siv\b/i.test(fullCode);
  const hasAead = /\baes-256-gcm\b/i.test(fullCode) && hasSetAad;
  const hasMlOrSlhDsa = ML_DSA_ALG_RE.test(fullCode) || SLH_DSA_ALG_RE.test(fullCode);
  const hasCompositeOrPqcSigAst =
    COMPOSITE_OID_RE.test(fullCode) || COMPOSITE_MLDSA_RE.test(fullCode) || hasMlOrSlhDsa;
  const hasSlhDsa = SLH_DSA_ALG_RE.test(fullCode);
  const hasPromisifySign = /\bpromisify\s*\(\s*(?:crypto\.)?sign\b/.test(fullCode);
  const hasWorkerThreads = /\bworker_threads\b/.test(fullCode);
  const hasPqJwt = /\b(?:SignJWT|jwtVerify)\b/.test(fullCode) && /\bML-DSA-(?:44|65|87)\b/i.test(fullCode);
  const hasAwsKemCmd = /\b(?:EncapsulateCommand|DecapsulateCommand)\b/.test(fullCode);
  const hasPqcOrEdCert = /(?:ml-?dsa|ed25519)/i.test(fullCode);
  const hasTlsExporter = /\b(?:tls-exporter|exportKeyingMaterial)\b/i.test(fullCode);
  const hasPqcKeyType = PQC_KEY_TYPE_RE.test(fullCode);
  const hasPqcAlgName = /(?:ml-kem|ml-dsa|slh-dsa)/i.test(fullCode);
  const hasPqcConfig = MLKEM_GROUP_RE.test(fullCode) || ML_KEM_ALG_RE.test(fullCode);
  const hasGroupOption = /\b(?:ecdhCurve|ssl_groups|sslGroups)\b/.test(fullCode);
  const hasGroupProof = GROUP_PROOF_RE.test(fullCode);
  const astCodeLines = fullCode.split(/\r\n|\r|\n/);
  let reportedSslmodeWindow = false;
  let reportedCaAlias = false;
  let checkedOverwriteTrap = false;
  let reportedZeroize = false;
  const handledKyberLiterals = new Set();
  const newPoolLines = [];
  const aeadBindings = [];
  const scopeStack = [new Map()];
  const boundNameForCall = new WeakMap();
  const bindingByCallNode = new WeakMap();
  const deferredChainedCalls = [];
  let sawExplicitGroupList = false;
  const groupListValues = [];
  let reportedCtxOnce = false;
  let reportedOtsOnce = false;
  let reportedWebCryptoOnce = false;
  let reportedSshAgent = false;
  let webDecapCalls = 0;
  let walkSteps = 0;
  const SCOPE_NODE_TYPES = new Set([
    'FunctionDeclaration',
    'FunctionExpression',
    'ArrowFunctionExpression',
    'StaticBlock',
  ]);

  function currentScope() {
    return scopeStack[scopeStack.length - 1];
  }

  function lookupActiveAead(name) {
    for (let s = scopeStack.length - 1; s >= 0; s--) {
      if (scopeStack[s].has(name)) return scopeStack[s].get(name);
    }
    return null;
  }

  function collectParamNames(params, out) {
    if (!Array.isArray(params)) return;
    const pStack = [...params];
    let steps = 0;
    while (pStack.length && steps++ < 64) {
      const p = pStack.pop();
      if (!p || typeof p !== 'object') continue;
      if (p.type === 'Identifier') out.push(p.name);
      else if (p.type === 'AssignmentPattern') pStack.push(p.left);
      else if (p.type === 'RestElement') pStack.push(p.argument);
      else if (p.type === 'ObjectPattern') {
        for (const prop of p.properties || []) {
          if (prop.type === 'Property') pStack.push(prop.value);
          else if (prop.type === 'RestElement') pStack.push(prop.argument);
        }
      } else if (p.type === 'ArrayPattern') {
        for (const el of p.elements || []) if (el) pStack.push(el);
      }
    }
  }

  function isVerifyCallExpr(expr) {
    let cur = expr;
    for (let d = 0; cur && d < 6; d++) {
      if (cur.type === 'AwaitExpression') {
        cur = cur.argument;
        continue;
      }
      if (cur.type === 'ChainExpression') {
        cur = cur.expression;
        continue;
      }
      break;
    }
    if (!cur || cur.type !== 'CallExpression') return false;
    const c = cur.callee;
    const name =
      c?.type === 'Identifier' ? c.name : c?.type === 'MemberExpression' ? memberPropName(c) : null;
    return typeof name === 'string' && /^verify/i.test(name);
  }

  function isCreateCipherCall(callNode) {
    if (!callNode || callNode.type !== 'CallExpression') return false;
    const c = callNode.callee;
    const name =
      c?.type === 'Identifier' ? c.name : c?.type === 'MemberExpression' ? memberPropName(c) : null;
    return name === 'createCipheriv' || name === 'createDecipheriv';
  }

  function findRootCipherCall(expr) {
    let cur = expr;
    for (let depth = 0; cur && depth < 8; depth++) {
      if (cur.type === 'CallExpression') {
        if (isCreateCipherCall(cur)) return cur;
        if (cur.callee?.type === 'MemberExpression') {
          cur = cur.callee.object;
          continue;
        }
      }
      break;
    }
    return null;
  }

  function findChainRoot(expr) {
    let cur = expr;
    for (let depth = 0; cur && depth < 8; depth++) {
      if (cur.type === 'Identifier') return cur;
      if (cur.type === 'CallExpression') {
        if (isCreateCipherCall(cur)) return cur;
        if (cur.callee?.type === 'MemberExpression') {
          cur = cur.callee.object;
          continue;
        }
      }
      break;
    }
    return cur;
  }

  function applyAeadMethodCall(binding, fnName, node, line) {
    if (fnName === 'setAAD') {
      if (binding) {
        binding.aadCalls++;
        if (binding.isGcmSiv) {
          if (isZeroLengthAadNode(node.arguments[0])) {
            add('42', line, MSG_GCMSIV_EMPTY_AAD, DETAIL_42);
          }
          if (binding.aadCalls >= 2) {
            add('42', line, MSG_GCMSIV_MULTI_AAD, DETAIL_42);
          }
        }
      } else if (hasGcmSiv && isZeroLengthAadNode(node.arguments[0])) {
        add('42', line, MSG_GCMSIV_EMPTY_AAD, DETAIL_42);
      }
    } else if (binding) {
      if (fnName === 'update') binding.hasUpdate = true;
      else if (fnName === 'final') binding.hasFinal = true;
      else if (fnName === 'setAuthTag') binding.hasSetAuthTag = true;
    }
  }

  const stack = [ast];

  while (stack.length) {
    const node = stack.pop();
    if (!node || typeof node !== 'object') continue;
    if (node.__popScope) {
      if (scopeStack.length > 1) scopeStack.pop();
      continue;
    }
    const line = node.loc ? node.loc.start.line : 1;

    if (SCOPE_NODE_TYPES.has(node.type)) {
      const childScope = new Map();
      if (node.params) {
        const paramNames = [];
        collectParamNames(node.params, paramNames);
        for (const pName of paramNames) childScope.set(pName, null);
      }
      scopeStack.push(childScope);
      stack.push({ __popScope: true });
    }

    if (++walkSteps > MAX_WALK_STEPS) {
      add('56', 1, MSG_AST_STEP_LIMIT, DETAIL_56);
      break;
    }

    if (node.type === 'VariableDeclarator' && node.id?.type === 'Identifier') {
      const rootCall = node.init?.type === 'CallExpression' ? findRootCipherCall(node.init) : null;
      if (rootCall) {
        boundNameForCall.set(rootCall, node.id.name);
      } else {
        // Non-AEAD declaration shadows any prior or outer AEAD binding with the same name.
        currentScope().set(node.id.name, null);
      }
    } else if (node.type === 'AssignmentExpression' && node.operator === '=' && node.left?.type === 'Identifier') {
      const rootCall = node.right?.type === 'CallExpression' ? findRootCipherCall(node.right) : null;
      if (rootCall) {
        boundNameForCall.set(rootCall, node.left.name);
      } else {
        currentScope().set(node.left.name, null);
      }
    }

    if (node.type === 'NewExpression') {
      const calleeName =
        node.callee.type === 'Identifier' ? node.callee.name : memberPropName(node.callee);

      if (calleeName && POOL_CTORS.has(calleeName) && node.arguments[0]?.type === 'ObjectExpression') {
        const props = node.arguments[0].properties.filter((p) => p.type === 'Property');
        let uriHasSslParam = false;
        let sslObjProp = null;
        for (const p of props) {
          const k = propKeyName(p);
          if (k === 'connectionString' || k === 'url' || k === 'uri') {
            const s = inspectableString(p.value);
            if (s && URI_SSL_PARAM_RE.test(s)) uriHasSslParam = true;
          } else if (k === 'ssl' && p.value?.type === 'ObjectExpression') {
            sslObjProp = p;
            for (const q of p.value.properties) {
              if (q.type !== 'Property') continue;
              const qk = propKeyName(q);
              if (qk === 'rootCa' || qk === 'caFile' || qk === 'caPath' || qk === 'sslrootcert' || qk === 'rootCAs' || qk === 'trustedCAs') {
                add('40', q.loc ? q.loc.start.line : line, MSG_WRAP_CA_ALIAS, DETAIL_40);
              }
            }
          } else if (k === 'sslmode') {
            const mode = inspectableString(p.value);
            if (mode && /^(?:allow|prefer)$/i.test(mode) && !props.some((q) => propKeyName(q) === 'sslnegotiation' && /direct/i.test(inspectableString(q.value) || ''))) {
              add(
                '39',
                p.loc ? p.loc.start.line : line,
                MSG_SSLMODE_RETRY_WINDOW,
                DETAIL_39,
              );
            }
          } else if (k === 'rootCa' || k === 'caFile' || k === 'caPath' || k === 'sslrootcert' || k === 'rootCAs' || k === 'trustedCAs') {
            add(
              '40',
              p.loc ? p.loc.start.line : line,
              MSG_WRAP_CA_ALIAS,
              DETAIL_40,
            );
          } else if (k === 'enableChannelBinding') {
            add(
              '40',
              p.loc ? p.loc.start.line : line,
              MSG_ENABLE_CHANNEL_BINDING_DEPRECATED,
              DETAIL_40,
            );
          }
        }
        if (!checkedOverwriteTrap && URI_SSL_PARAM_RE.test(cleanText)) {
          const at = cleanText.indexOf('{', cleanText.indexOf('connectionString'));
          const body = at >= 0 ? cleanText.slice(at + 1, at + 4000) : '';
          if (body && URI_SSL_PARAM_RE.test(body) && /\bssl\s*:/.test(body)) {
            add(
              '39',
              cleanText.slice(0, at).split(/\r\n|\r|\n/).length,
              'node-postgres connectionString contains SSL query parameters alongside an explicit ssl object; pg silently overwrites the ssl object (dropping ecdhCurve/minVersion/ca). Remove SSL query params from connectionString.',
              DETAIL_39,
            );
          }
        }
        checkedOverwriteTrap = true;
        if (uriHasSslParam && sslObjProp) {
          add(
            '39',
            sslObjProp.loc ? sslObjProp.loc.start.line : line,
            'node-postgres connectionString contains SSL query parameters alongside an explicit ssl object; pg silently overwrites the ssl object (dropping ecdhCurve/minVersion/ca). Remove SSL query params from connectionString.',
            DETAIL_39,
          );
        }
      } else if (calleeName === 'EncapsulateCommand' || calleeName === 'DecapsulateCommand') {
        const arg0 = node.arguments[0];
        if (arg0 && arg0.type === 'ObjectExpression') {
          for (const p of arg0.properties) {
            if (p.type !== 'Property') continue;
            const k = propKeyName(p);
            const pLine = p.loc ? p.loc.start.line : line;
            if (k === 'KeyEncapsulationAlgorithm') {
              add(
                '44',
                pLine,
                'Invalid AWS KMS ML-KEM parameter KeyEncapsulationAlgorithm detected; the official AWS KMS Encapsulate/Decapsulate parameter is EncapsulationAlgorithm: "ML_KEM".',
                DETAIL_44,
              );
            } else if (k === 'CiphertextBlob') {
              add(
                '44',
                pLine,
                'Invalid AWS KMS ML-KEM field CiphertextBlob detected; official AWS KMS Encapsulate/Decapsulate uses SharedSecretCiphertextBlob.',
                DETAIL_44,
              );
            }
          }
        }
        if (calleeName === 'DecapsulateCommand' && !hasAead) {
          add(
            '44',
            line,
            'AWS KMS DecapsulateCommand detected without AEAD (aes-256-gcm + setAAD) key confirmation; FIPS 203 implicit rejection returns a pseudorandom 32 B SharedSecret on tampered ciphertexts without throwing.',
            DETAIL_44,
          );
        }
      } else if (calleeName === 'ScheduleKeyDeletionCommand') {
        add(
          '44',
          line,
          'KMS ScheduleKeyDeletionCommand detected; verify retention exceeds the longest PostgreSQL physical backup and WAL/PITR archive window plus audit grace before retiring a KEK.',
          DETAIL_44,
        );
      }
    } else if (node.type === 'LogicalExpression' && node.operator === '||') {
      if (hasCompositeOrPqcSigAst && isVerifyCallExpr(node.left) && isVerifyCallExpr(node.right)) {
        add('56', line, MSG_COMPOSITE_OR_VERIFY, DETAIL_56);
      }
    } else if (node.type === 'ObjectExpression') {
      let hasEcdhPqc = false;
      let minVerLine = 0;
      let minVerVal = null;
      let requestCertTrueLine = 0;
      let rejectUnauthFalse = false;
      for (const p of node.properties) {
        if (p.type !== 'Property') continue;
        const k = propKeyName(p);
        const pLine = p.loc ? p.loc.start.line : line;
        const sv = fixedStringValue(p.value);
        if (k === 'requestCert' && p.value?.type === 'Literal' && p.value.value === true) {
          requestCertTrueLine = pLine;
        } else if (k === 'rejectUnauthorized' && p.value?.type === 'Literal' && p.value.value === false) {
          rejectUnauthFalse = true;
        }
        if (EXPLICIT_GROUP_LIST_KEYS.has(k) && sv !== null) {
          sawExplicitGroupList = true;
          groupListValues.push({ value: sv, line: pLine });
        }
        if (k === 'ecdhCurve' && sv !== null) {
          if (DRAFT_KYBER_GROUP_RE.test(sv)) {
            handledKyberLiterals.add(p.value);
            add(
              '39',
              pLine,
              'Deprecated Kyber draft TLS group in ecdhCurve; migrate to finalized RFC 10024 hybrid groups (X25519MLKEM768 / SecP256r1MLKEM768).',
              DETAIL_39,
            );
          } else if (hasMlkemGroupToken(sv)) {
            hasEcdhPqc = true;
            if (DEFAULT_GROUP_TOKEN_RE.test(sv)) {
              add('39', pLine, MSG_DEFAULT_GROUP_DOWNGRADE, DETAIL_39);
            }
            if (isStandaloneOnlyMlkemGroup(sv)) {
              add('39', pLine, MSG_STANDALONE_MLKEM_GROUP, DETAIL_39);
            }
          } else {
            add(
              '39',
              pLine,
              'TLS ecdhCurve omits RFC 10024 hybrid PQC groups; configure X25519MLKEM768:SecP256r1MLKEM768 on Node.js 24.8+/26.',
              DETAIL_39,
            );
          }
        } else if (k === 'minVersion' && sv !== null) {
          minVerLine = pLine;
          minVerVal = sv;
        } else if (k === 'ciphers' && sv !== null && TLS13_128_CIPHER_RE.test(sv)) {
          add(
            '39',
            pLine,
            'TLS 1.3 ciphers explicitly permits 128-bit suite(s); prefer TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256.',
            DETAIL_39,
          );
        }
      }
      if (hasEcdhPqc && minVerLine && minVerVal && minVerVal !== 'TLSv1.3') {
        add(
          '39',
          minVerLine,
          'TLS options configure PQC hybrid ecdhCurve while minVersion allows pre-TLS 1.3; enforce minVersion: "TLSv1.3".',
          DETAIL_39,
        );
      }
      if (minVerLine && (minVerVal === 'TLSv1' || minVerVal === 'TLSv1.1')) {
        add('56', minVerLine, MSG_LEGACY_TLS_RFC9846, DETAIL_56);
      }
      if (requestCertTrueLine && rejectUnauthFalse && minVerVal !== 'TLSv1.3') {
        add('56', requestCertTrueLine, MSG_MTLS_RENEGOTIATION, DETAIL_56);
      }
    } else if (node.type === 'MemberExpression') {
      const mName = memberPropName(node);
      if (hasAwsKemCmd && mName === 'CiphertextBlob') {
        add(
          '44',
          line,
          'Invalid AWS KMS ML-KEM response field CiphertextBlob accessed; official AWS KMS Encapsulate returns SharedSecretCiphertextBlob.',
          DETAIL_44,
        );
      }
    } else if (node.type === 'ImportDeclaration') {
      const mod = fixedStringValue(node.source);
      if (mod && THIRD_PARTY_PQC_PKG_RE.test(mod)) {
        add(
          '41',
          line,
          'Third-party PQC package imported (@noble/post-quantum / oqs-provider / liboqs); prefer native Node.js 24.8+/26 OpenSSL 3.5 node:crypto for constant-time and FIPS 140-3 alignment.',
          DETAIL_41,
        );
      }
    } else if (node.type === 'CallExpression') {
      const callee = node.callee;
      const fnName =
        callee.type === 'Identifier'
          ? callee.name
          : callee.type === 'MemberExpression'
            ? memberPropName(callee)
            : null;
      const objName =
        callee.type === 'MemberExpression'
          ? callee.object.type === 'Identifier'
            ? callee.object.name
            : memberPropName(callee.object)
          : null;

      if (fnName === 'require') {
        const mod = fixedStringValue(node.arguments[0]);
        if (mod && THIRD_PARTY_PQC_PKG_RE.test(mod)) {
          add(
            '41',
            line,
            'Third-party PQC package required (@noble/post-quantum / oqs-provider / liboqs); prefer native Node.js 24.8+/26 OpenSSL 3.5 node:crypto for constant-time and FIPS 140-3 alignment.',
            DETAIL_41,
          );
        }
      } else if ((fnName === 'encapsulate' || fnName === 'decapsulate') && objName === 'subtle') {
        if (!reportedWebCryptoOnce) {
          reportedWebCryptoOnce = true;
          add('41', line, MSG_WC_ENCAPSULATE, DETAIL_41);
        }
        if (fnName === 'decapsulate') {
          webDecapCalls += 1;
          if (webDecapCalls === 2) add('41', line, MSG_MULTI_INSTANCE_WEB_DECAP, DETAIL_41);
        }
      } else if (fnName === 'encapsulate' || fnName === 'decapsulate') {
        if (!hasFillZero && !reportedZeroize) {
          reportedZeroize = true;
          add(
            '41',
            line,
            'KEM encapsulate/decapsulate found without Buffer.fill(0) secret zeroization in this module; zeroize intermediate shared secrets and seeds in a finally block (NIST SP 800-227).',
            DETAIL_41,
          );
        }
        if (!hasKdf) {
          add(
            '41',
            line,
            'KEM encapsulate/decapsulate found without an approved KDF (HKDF / SHA-3 domain-separated combiner) in this module; derive symmetric keys via SP 800-56C / SP 800-227 instead of using raw shared secrets directly.',
            DETAIL_41,
          );
        }
      } else if (fnName === 'createPublicKey' || fnName === 'createPrivateKey') {
        const opt = node.arguments[0];
        if (opt && opt.type === 'ObjectExpression') {
          if (!reportedSslmodeWindow) {
            const lineText = astCodeLines[(node.loc && node.loc.start.line ? node.loc.start.line : 1) - 1] || '';
            if (SSLMODE_PROPERTY_RE.test(lineText)) {
              reportedSslmodeWindow = true;
              add('39', node.loc.start.line, MSG_SSLMODE_RETRY_WINDOW, DETAIL_39);
            }
          }
          if (!reportedCaAlias) {
            const lineText = astCodeLines[(node.loc && node.loc.start.line ? node.loc.start.line : 1) - 1] || '';
            if (WRAP_CA_ALIAS_RE.test(lineText)) {
              reportedCaAlias = true;
              add('40', node.loc.start.line, MSG_WRAP_CA_ALIAS, DETAIL_40);
            }
          }
          let isRaw = false;
          let hasTypeProp = false;
          let hasAsymType = false;
          let isRawPublicPqc = false;
          let rawPublicLine = line;
          for (const p of opt.properties) {
            if (p.type !== 'Property') continue;
            const k = propKeyName(p);
            const sv = fixedStringValue(p.value);
            if (k === 'format' && (sv === 'raw-public' || sv === 'raw-seed')) isRaw = true;
            if (k === 'format' && sv === 'raw-public') {
              const keySrc = fixedStringValue(node.arguments[1]) || '';
              if (ML_KEM_ALG_RE.test(keySrc) || ML_DSA_ALG_RE.test(keySrc)) {
                isRawPublicPqc = true;
                rawPublicLine = p.loc ? p.loc.start.line : line;
              }
            }
            if (k === 'type') hasTypeProp = true;
            if (k === 'asymmetricKeyType') hasAsymType = true;
          }
          if (isRawPublicPqc) add('41', rawPublicLine, MSG_RAW_PUBLIC_EXPORT, DETAIL_41);
          if (isRaw && hasTypeProp && !hasAsymType) {
            add(
              '41',
              line,
              'Node.js raw-public/raw-seed key import requires asymmetricKeyType (not type); replace type with asymmetricKeyType.',
              DETAIL_41,
            );
          }
        }
      } else if (fnName === 'export' && hasPqcKeyType) {
        const fmt = fixedStringValue(node.arguments[0] && node.arguments[0].properties
          ? (node.arguments[0].properties.find((q) => q.type === 'Property' && propKeyName(q) === 'format') || {}).value
          : null);
        if (fmt === 'raw-public' && hasPqcAlgName) add('41', line, MSG_RAW_PUBLIC_EXPORT, DETAIL_41);
      } else if (fnName === 'createCipheriv' || fnName === 'createDecipheriv') {
        const alg = fixedStringValue(node.arguments[0]);
        if (alg && FLAGGED_SYMMETRIC_RE.test(alg)) {
          add('42', line, cipherPolicyMessage(alg), DETAIL_42);
        } else if (
          fnName === 'createCipheriv' &&
          alg &&
          /^aes-256-gcm$/i.test(alg) &&
          !hasSetAad
        ) {
          add(
            '42',
            line,
            'AES-256-GCM encryption detected without setAAD() binding; bind table|row_id|column|key_version in AAD to block cross-row ciphertext cut-and-paste attacks.',
            DETAIL_42,
          );
        }
        if (alg && AEAD_CIPHER_RE.test(alg)) {
          const opts = node.arguments[3];
          if (opts && opts.type === 'ObjectExpression') {
            for (const p of opts.properties) {
              if (p.type !== 'Property' || propKeyName(p) !== 'authTagLength') continue;
              if (p.value?.type === 'Literal' && typeof p.value.value === 'number' && p.value.value < 16) {
                add('42', p.loc ? p.loc.start.line : line, MSG_SHORT_AUTH_TAG, DETAIL_42);
              }
            }
          }
          if (fnName === 'createCipheriv' && isStaticIvNode(node.arguments[2])) {
            add('42', line, MSG_STATIC_AEAD_IV, DETAIL_42);
          }
          if (fnName === 'createCipheriv' && isShortLiteralIvNode(node.arguments[2])) {
            add('42', line, MSG_SHORT_AEAD_IV, DETAIL_42);
          }
          const boundName = boundNameForCall.get(node) || null;
          const binding = {
            name: boundName,
            kind: fnName === 'createCipheriv' ? 'cipher' : 'decipher',
            isGcmSiv: GCM_SIV_ALG_RE.test(alg),
            line,
            aadCalls: 0,
            hasUpdate: false,
            hasFinal: false,
            hasSetAuthTag: false,
          };
          aeadBindings.push(binding);
          bindingByCallNode.set(node, binding);
          if (boundName) currentScope().set(boundName, binding);
        } else if (boundNameForCall.has(node)) {
          currentScope().set(boundNameForCall.get(node), null);
        }
      } else if (
        callee.type === 'MemberExpression' &&
        (fnName === 'setAAD' || fnName === 'update' || fnName === 'final' || fnName === 'setAuthTag')
      ) {
        const rootExpr = findChainRoot(callee.object);
        if (rootExpr && rootExpr.type === 'Identifier') {
          // Resolve Identifier-rooted receivers (including d.setAAD().setAuthTag().update()) immediately in current lexical scope.
          applyAeadMethodCall(lookupActiveAead(rootExpr.name), fnName, node, line);
        } else if (rootExpr && rootExpr.type === 'CallExpression' && isCreateCipherCall(rootExpr)) {
          // Only anonymous createCipheriv/createDecipheriv(...).method() chains defer to WeakMap lookup by exact AST node.
          deferredChainedCalls.push({ rootCallNode: rootExpr, node, fnName, line });
        } else {
          applyAeadMethodCall(null, fnName, node, line);
        }
      } else if (fnName === 'generateKeyPairSync') {
        const alg = fixedStringValue(node.arguments[0]);
        if (alg && PQC_KEY_TYPE_RE.test(alg)) {
          add(
            '45',
            line,
            'Synchronous PQC generateKeyPairSync detected; offload key generation via promisify(crypto.generateKeyPair) or worker_threads to avoid blocking the Node.js event loop.',
            DETAIL_45,
          );
        }
      } else if ((fnName === 'sign' || fnName === 'verify') && (objName === 'crypto' || callee.type === 'Identifier')) {
        const algArg = node.arguments[0];
        const algStr = fixedStringValue(algArg);
        const isNullAlg = algArg && algArg.type === 'Literal' && algArg.value === null;
        if (hasMlOrSlhDsa && algStr && PREHASH_ALGS.has(algStr.toLowerCase())) {
          add(
            '43',
            line,
            'Non-null hash algorithm passed to sign/verify alongside ML-DSA/SLH-DSA; Pure FIPS 204/205 requires null as the first argument.',
            DETAIL_43,
          );
        }
        if (isNullAlg) {
          // Check context length / presence in key options object (arg[2]).
          const keyOpt = node.arguments[2];
          if (keyOpt && keyOpt.type === 'ObjectExpression') {
            let hasCtx = false;
            for (const p of keyOpt.properties) {
              if (p.type !== 'Property') continue;
              if (propKeyName(p) === 'context') {
                hasCtx = true;
                const ctxStr = fixedStringValue(p.value);
                if (ctxStr && Buffer.byteLength(ctxStr, 'utf8') > 255) {
                  add(
                    '43',
                    p.loc ? p.loc.start.line : line,
                    'FIPS 204/205 signature context exceeds the 255-byte standard maximum.',
                    DETAIL_43,
                  );
                }
              }
            }
            if (!hasCtx && hasMlOrSlhDsa && !reportedCtxOnce) {
              reportedCtxOnce = true;
              add(
                '43',
                line,
                'ML-DSA/SLH-DSA sign/verify key options omit a domain-separation context string; supply a per-purpose context (<= 255 bytes) to block cross-protocol signature replay.',
                DETAIL_43,
              );
            }
          }
          // Check synchronous SLH-DSA signing (no callback as 4th arg for sign).
          const hasCallback =
            (fnName === 'sign' && node.arguments.length >= 4) ||
            (fnName === 'verify' && node.arguments.length >= 5);
          if (hasMlOrSlhDsa && node.arguments.length >= 6) add('47', line, MSG_SSH_AGENT_SIGNATURE, DETAIL_47);
          if (fnName === 'sign' && hasSlhDsa && !hasCallback && !hasPromisifySign && !hasWorkerThreads) {
            add(
              '45',
              line,
              'Synchronous SLH-DSA signing (~250 ms/op) detected on the main thread; isolate SLH-DSA in dedicated worker_threads or an offline batch worker to prevent event-loop stalls.',
              DETAIL_45,
            );
          }
        }
      } else if (fnName === 'agent' && /^(?:ssh|ssh2|ssh2Promises)$/.test(objName || '') && !reportedSshAgent) {
        reportedSshAgent = true;
        add('47', line, MSG_SSH_AGENT_SIGNATURE, DETAIL_47);
      } else if (fnName === 'createHash' || fnName === 'createHmac') {
        const digest = fixedStringValue(fnName === 'createHmac' ? node.arguments[1] : node.arguments[0]);
        if (digest && PQC_KEY_TYPE_RE.test(digest)) add('41', line, MSG_PQC_DIGEST_ALG, DETAIL_41);
      } else if (fnName === 'jwtVerify' && (hasMlOrSlhDsa || hasPqJwt)) {
        const verifyOpts = node.arguments[2];
        let hasAlgs = false;
        if (verifyOpts && verifyOpts.type === 'ObjectExpression') {
          hasAlgs = verifyOpts.properties.some((p) => p.type === 'Property' && propKeyName(p) === 'algorithms');
        }
        if (!hasAlgs) {
          add(
            '43',
            line,
            'jose jwtVerify on a PQ-JWT path omits an explicit algorithms allowlist; specify algorithms: ["ML-DSA-65"] to prevent algorithm downgrade.',
            DETAIL_43,
          );
        }
      } else if (fnName === 'cookie' && hasPqJwt) {
        add(
          '43',
          line,
          'ML-DSA PQ-JWT (~4.8 KB) exceeds the RFC 6265 4,096 B browser cookie limit; store a 32 B opaque BFF session ID in cookies or send PQ-JWT via Authorization: Bearer.',
          DETAIL_43,
        );
      }
    } else if (node.type === 'Literal' && typeof node.value === 'string') {
      if (DRAFT_KYBER_GROUP_RE.test(node.value) && !handledKyberLiterals.has(node)) {
        add(
          '39',
          line,
          'Deprecated Kyber draft TLS group literal detected; migrate to finalized RFC 10024 hybrid groups.',
          DETAIL_39,
        );
      }
      if (DRAFT_PQC_ALG_RE.test(node.value)) {
        add(
          '41',
          line,
          'Non-finalized or pre-FIPS PQC algorithm name detected (FN-DSA/Falcon/HQC/Dilithium/SPHINCS+); use finalized FIPS 203-205 names (ml-kem-*, ml-dsa-*, slh-dsa-*) for production baselines.',
          DETAIL_41,
        );
      }
      if (hasPqcOrEdCert && !hasTlsExporter && /\btls-server-end-point\b/i.test(node.value)) {
        add('40', line, MSG_RFC5929_PQC_CERT, DETAIL_40);
      }
    }

    for (const key of Object.keys(node)) {
      if (key === 'loc' || key === 'start' || key === 'end' || key === 'range') continue;
      const child = node[key];
      if (Array.isArray(child)) {
        for (let i = child.length - 1; i >= 0; i--) {
          if (child[i] && typeof child[i].type === 'string') stack.push(child[i]);
        }
      } else if (child && typeof child.type === 'string') {
        stack.push(child);
      }
    }
  }

  // Resolve anonymous chained AEAD calls (e.g. createDecipheriv(...).setAAD(aad).update(ct)) by exact AST CallExpression node.
  for (let idx = deferredChainedCalls.length - 1; idx >= 0; idx--) {
    const { rootCallNode, node, fnName, line } = deferredChainedCalls[idx];
    applyAeadMethodCall(bindingByCallNode.get(rootCallNode) || null, fnName, node, line);
  }

  if (newPoolLines.length) {
    for (let i = newPoolLines[0] - 1; i < codeLines.length; i += 1) {
      const text = codeLines[i];
      if (!reportedSslmodeWindow && SSLMODE_PROPERTY_RE.test(text)) {
        reportedSslmodeWindow = true;
        add('39', i + 1, MSG_SSLMODE_RETRY_WINDOW, DETAIL_39);
      }
      if (!reportedCaAlias && WRAP_CA_ALIAS_RE.test(text)) {
        reportedCaAlias = true;
        add('40', i + 1, MSG_WRAP_CA_ALIAS, DETAIL_40);
      }
    }
  }

  for (const b of aeadBindings) {
    if (b.kind !== 'decipher') continue;
    if (b.hasUpdate && !b.hasFinal) {
      add('42', b.line, MSG_AEAD_NO_FINAL, DETAIL_42);
    } else if (b.hasFinal && !b.hasSetAuthTag) {
      add('42', b.line, MSG_AEAD_NO_SET_AUTH_TAG, DETAIL_42);
    }
  }

  // postgresql.conf style assignment (ssl_groups = 'X25519:...') never forms an object literal.
  if (!sawExplicitGroupList && hasGroupOption) {
    const m = fullCode.matchAll(GROUP_LIST_SETTING_RE).next().value;
    if (m) {
      sawExplicitGroupList = true;
      groupListValues.push({ value: m[1], line: fullCode.slice(0, m.index).split('\n').length });
    }
  }
  // A custom identity check is an options-object property, so it has no call expression of its own.
  const ownIdentityAt = ownIdentityCheckAt(fullCode);
  if (ownIdentityAt !== -1) add('40', lineAt(fullCode, ownIdentityAt), MSG_SKIP_CHAIN_VERIFICATION, DETAIL_40);
  const pqcLine = () => lineOfMatch(fullCode, MLKEM_GROUP_RE.test(fullCode) ? MLKEM_GROUP_RE : ML_KEM_ALG_RE);
  if (sawExplicitGroupList) {
    for (const g of groupListValues) {
      if (isClassicalOnlyGroupList(g.value)) add('49', g.line, MSG_PINNED_CLASSICAL_GROUPS, DETAIL_49);
      if (isStandaloneOnlyMlkemGroup(g.value)) add('39', g.line, MSG_STANDALONE_MLKEM_GROUP, DETAIL_39);
    }
  } else if (hasPqcConfig) {
    add('49', pqcLine(), MSG_PQC_GROUPS_NOWHERE, DETAIL_49);
  }
  if (hasPqcConfig && hasGroupOption && !hasGroupProof) {
    add('49', pqcLine(), MSG_GROUP_PROOF, DETAIL_49);
  }
  if (STATEFUL_HBS_RE.test(fullCode) && !CHAIN_SIG_ALLOWLIST_RE.test(fullCode) && !reportedOtsOnce) {
    reportedOtsOnce = true;
    const hbsLine = lineOfMatch(fullCode, STATEFUL_HBS_RE);
    add('49', hbsLine, MSG_CHAIN_SIG_FAMILY, DETAIL_49);
    add('47', hbsLine, 'Stateful hash signature (HSS/XMSS) key material used without a persisted nextIndex/OTS ledger reference; a SIGKILLed worker inside a resizable VM can leave the last index reusable (RFC 9802, SP 800-208). Keep an append-only ledger and reserve the index before signing.', DETAIL_47);
  }
  inspectJsPqcControls50to55(astCodeLines, add);
  inspectJsPqcControl56(astCodeLines, add, { astHandled: true });
  inspectJsPqcControls57to61(astCodeLines, add);
  inspectJsPqcControls62to66(astCodeLines, add);
  inspectJsPqcControls67to68(astCodeLines, add);
  inspectJsPqcControls72to73(astCodeLines, add);
  inspectJsPqcV033(astCodeLines, add);
  inspectPgChannelScramOptions(astCodeLines, fullCode, add);

}

// Control 68 (v0.21.0): DNS resolver configuration (named.conf / unbound.conf).
// Validation disabled, a classical-only algorithm allowlist, or no TCP fallback
// path for oversized ML-DSA-44 responses are findings; comment lines are skipped.
function inspectDnsConfigPqc(lines, add) {
  let reportedDisabled = false;
  let reportedClassical = false;
  let reportedTcp = false;
  for (let i = 0; i < lines.length; i++) {
    const stripped = stripConfigComment(lines[i], false).trim();
    if (!stripped) continue;
    const line = i + 1;
    if (!reportedDisabled && DNSSEC_DISABLED_RE.test(stripped)) {
      reportedDisabled = true;
      add('68', line, MSG_DNSSEC_DISABLED, DETAIL_68);
    }
    if (
      !reportedClassical &&
      DNSSEC_ALG_LIST_RE.test(stripped) &&
      DNSSEC_CLASSICAL_ALG_RE.test(stripped) &&
      !DNSSEC_PQ_ALG_RE.test(stripped)
    ) {
      reportedClassical = true;
      add('68', line, MSG_DNSSEC_CLASSICAL_ONLY, DETAIL_68);
    }
    if (!reportedTcp && DNS_TCP_FALLBACK_OFF_RE.test(stripped)) {
      reportedTcp = true;
      add('68', line, MSG_DNS_TCP_FALLBACK_OFF, DETAIL_68);
    }
  }
}

// sslmode=disable in a URL or a psql string, and "sslmode": "disable" as a JSON field.
const WEAK_SCRIPT_SSLMODE_RE = /\bsslmode["'\\]{0,2}\s{0,8}[=:]\s{0,8}["'\\]{0,2}(?:disable|no-verify|require|verify-ca)\b/i;

function inspectPackagePqc(text, add) {
  let manifest;
  try {
    manifest = JSON.parse(text.replace(/^\uFEFF/, ''));
  } catch {
    return;
  }
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) return;
  const lines = text.split(/\r\n|\r|\n/);
  const findLine = (needle) => {
    const idx = lines.findIndex((l) => l.includes(`"${needle}"`));
    return idx === -1 ? 1 : idx + 1;
  };
  // A script with sslmode=verify-full or sslrootcert=ca.pem is right, so the value or the JSON key decides.
  for (const [re, control, message, detail] of [
    [WEAK_SCRIPT_SSLMODE_RE, '36', 'Weak or disabled PostgreSQL sslmode in package.json; require sslmode=verify-full.', DETAIL_36],
    [SSLMODE_RETRY_WINDOW_RE, '39', MSG_SSLMODE_RETRY_WINDOW, DETAIL_39],
    [/"sslmode"\s*:\s*"(?:allow|prefer)"/i, '39', MSG_SSLMODE_RETRY_WINDOW, DETAIL_39],
    [/"(?:caFile|rootCa|sslrootcert)"\s*:/, '40', MSG_WRAP_CA_ALIAS, DETAIL_40],
  ]) {
    const at = lines.findIndex((l) => re.test(l));
    if (at !== -1) add(control, at + 1, message, detail);
  }
  for (const field of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
    const deps = manifest[field];
    if (!deps || typeof deps !== 'object') continue;
    if (Object.hasOwn(deps, '@noble/post-quantum')) {
      add(
        '41',
        findLine('@noble/post-quantum'),
        'Package depends on @noble/post-quantum (pure JS, no independent third-party audit, non-constant-time JS timing caveats); prefer native Node.js 24.8+/26 node:crypto on multi-tenant servers.',
        DETAIL_41,
      );
      add('67', findLine('@noble/post-quantum'), MSG_PURE_JS_MLKEM, DETAIL_67);
      add('73', findLine('@noble/post-quantum'), MSG_PURE_JS_MLDSA, DETAIL_73);
    }
    if (Object.hasOwn(deps, 'liboqs-node') || Object.hasOwn(deps, 'oqs')) {
      add(
        '41',
        findLine(Object.hasOwn(deps, 'liboqs-node') ? 'liboqs-node' : 'oqs'),
        'Experimental OQS/liboqs binding dependency detected; OpenSSL 3.5+ native node:crypto supersedes liboqs for finalized FIPS 203-205 algorithms.',
        DETAIL_41,
      );
    }
  }
}

function inspectPqcSecurity(text, filePath) {
  const findings = [];
  if (typeof text !== 'string' || !text || typeof filePath !== 'string') return findings;
  const cleanText = stripInvisibleUnicode(text);
  const name = filePath.split(/[\\/]/).pop();
  const base = name.toLowerCase();
  const seen = new Set();

  function add(control, line, message, detail) {
    const key = `${control}:${line}:${message}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push({ file: filePath, control, line, message, detail });
  }

  if (base === 'package.json') {
    inspectPackagePqc(cleanText, add);
    return findings;
  }

  if (base === 'postgresql.conf' || base === 'postgresql.auto.conf') {
    inspectPgConfigPqc(cleanText.split(/\r\n|\r|\n/), base, add);
    return findings;
  }

  if (/^nginx(?:[.-][\w-]+(?:\.[\w-]+)*)?\.conf$/i.test(base)) {
    inspectNginxPqc(cleanText.split(/\r\n|\r|\n/), add);
    return findings;
  }

  if (/^haproxy(?:[.-][\w-]+(?:\.[\w-]+)*)?\.cfg$/i.test(base)) {
    inspectHaproxyPqc(cleanText.split(/\r\n|\r|\n/), add);
    return findings;
  }

  if (/^envoy(?:[.-][\w-]+(?:\.[\w-]+)*)?\.ya?ml$/i.test(base)) {
    inspectEnvoyPqc(cleanText.split(/\r\n|\r|\n/), add);
    return findings;
  }

  if (base === 'pgbouncer.ini') {
    inspectPgbouncerPqc(cleanText.split(/\r\n|\r|\n/), add);
    return findings;
  }

  if (/^(?:sshd_config|ssh_config)$/i.test(base)) {
    inspectSshPqc(cleanText.split(/\r\n|\r|\n/), add);
    return findings;
  }

  if (/^(?:ipsec\.conf|strongswan\.conf|swanctl\.conf)$/i.test(base)) {
    inspectIpsecPqc(cleanText.split(/\r\n|\r|\n/), add);
    return findings;
  }

  if (/^(?:named\.conf(?:\.[\w-]+)?|unbound\.conf)$/i.test(base)) {
    inspectDnsConfigPqc(cleanText.split(/\r\n|\r|\n/), add);
    return findings;
  }

  if (/^(?:openssl(?:[.-][\w-]+(?:\.[\w-]+)*)?\.cnf|fipsmodule\.cnf)$/i.test(base)) {
    inspectOpensslCnfPqc(cleanText.split(/\r\n|\r|\n/), add);
    return findings;
  }

  if (/^(?:dockerfile(?:\.[\w-]+)?|[\w-]+(?:\.[\w-]+)*\.dockerfile|(?:docker-)?compose(?:\.[\w-]+)*\.ya?ml)$/i.test(base)) {
    inspectContainerPqc(cleanText.split(/\r\n|\r|\n/), add);
    return findings;
  }

  if (/\.sql$/i.test(base)) {
    inspectSqlPqc(cleanText, filePath, add);
    return findings;
  }

  if (/\.(?:[cm]?[jt]sx?)$/i.test(base)) {
    const ast = parseJsSafe(cleanText);
    if (ast) inspectJsPqcAst(ast, cleanText, add);
    else inspectJsPqcFallback(cleanText, filePath, add);
  }

  return findings;
}

// Deterministic, content-free Cryptographic Bill of Materials (CBOM) summary for a scanned project.
function buildCbom(files) {
  const algorithms = new Set();
  const tlsGroups = new Set();
  const kmsProviders = new Set();
  const kpqcAlgorithms = new Set();
  const containerReadiness = { postgresMajors: new Set(), nodeMajors: new Set() };
  const findingsByControl = Object.create(null);
  const blindingObserved = { 'ntt-blinding': false, 'crt-blinding': false, 'fault-detection': false };
  let shufflingObserved = false;
  let keccakIntegrityObserved = false;
  let nativeOpenSslObserved = false;
  let implObserved = false;
  let pqcContextObserved = false;
  let totalPqcFindings = 0;

  for (const f of files) {
    if (!f || typeof f.text !== 'string' || typeof f.path !== 'string') continue;
    const clean = stripInvisibleUnicode(f.text);
    const axes = getBlindingAxes(clean);
    if (SHUFFLE_MARKER_RE.test(clean)) shufflingObserved = true;
    if (KECCAK_INTEGRITY_MARKER_RE.test(clean)) keccakIntegrityObserved = true;
    for (const axis of Object.keys(blindingObserved)) {
      if (axes[axis]) {
        blindingObserved[axis] = true;
        if (axis !== 'fault-detection' || /\b(?:fault[-_]?detect(?:ion)?|ntt[-_]?blinding|crt[-_]?blinding)\b/i.test(clean)) {
          implObserved = true;
        }
      }
    }
    if (/\b(?:node:crypto|ml-kem-(?:512|768|1024)|ml-dsa-(?:44|65|87)|ML-KEM|ML-DSA|SLH-DSA|openssl)\b/i.test(clean)) {
      pqcContextObserved = true;
    }
    if (/\b(?:node:crypto|OpenSSL\s*3\.[5-9]|openssl\s*3\.[5-9]|ml-kem-(?:512|768|1024)|ml-dsa-(?:44|65|87))\b/i.test(clean)) {
      nativeOpenSslObserved = true;
    }
    const pqcFindings = inspectPqcSecurity(clean, f.path);
    for (const item of pqcFindings) {
      totalPqcFindings++;
      findingsByControl[item.control] = (findingsByControl[item.control] || 0) + 1;
    }

    const algTokens = [
      ['ML-KEM-512', /\bml-kem-512\b/i],
      ['ML-KEM-768', /\bml-kem-768\b/i],
      ['ML-KEM-1024', /\bml-kem-1024\b/i],
      ['ML-DSA-44', /\bml-dsa-44\b/i],
      ['ML-DSA-65', /\bml-dsa-65\b/i],
      ['ML-DSA-87', /\bml-dsa-87\b/i],
      ['SLH-DSA', /\bslh-dsa-(?:sha2|shake)-(?:128|192|256)[sf]\b/i],
      ['AES-256-GCM', /\baes-256-gcm\b/i],
      ['SHA-384', /\bsha-?384\b/i],
      ['SHA3-256', /\bsha3-256\b/i],
      ['X25519', /\bx25519\b/i],
      ['SCRAM-SHA-256', /\bscram-sha-256\b/i],
      ['pgcrypto', /\bpgcrypto\b/i],
    ];
    for (const [label, re] of algTokens) {
      if (re.test(clean)) algorithms.add(label);
    }

    const groupTokens = [
      'X25519MLKEM768',
      'SecP256r1MLKEM768',
      'SecP384r1MLKEM1024',
      'X25519Kyber768Draft00',
    ];
    for (const g of groupTokens) {
      if (clean.includes(g)) tlsGroups.add(g);
    }

    if (/\b(?:EncapsulateCommand|DecapsulateCommand|KMSClient)\b/.test(clean)) kmsProviders.add('aws-kms');
    if (/\b(?:KeyManagementServiceClient|PQ_SIGN_ML_DSA|PQ_SIGN_SLH_DSA)\b/.test(clean)) kmsProviders.add('gcp-kms');
    if (/\b(?:pki_pqc|vault\s+write)\b/i.test(clean)) kmsProviders.add('hashicorp-vault');
    if (/\b(?:pkcs11-provider|CKM_ML_KEM|C_EncapsulateKey)\b/i.test(clean)) kmsProviders.add('pkcs11-v3.2-hsm');

    for (const [name, re] of [
      ['SMAUG-T', /\bSMAUG-T\b/i],
      ['NTRU+', /\bNTRU\+/i],
      ['HAETAE', /\bHAETAE\b/i],
      ['AIMer', /\bAIMer\b/i],
    ]) {
      if (re.test(clean)) kpqcAlgorithms.add(name);
    }

    const base = f.path.split(/[\\/]/).pop().toLowerCase();
    if (/^(?:dockerfile(?:\.[\w-]+)?|[\w-]+(?:\.[\w-]+)*\.dockerfile|(?:docker-)?compose(?:\.[\w-]+)*\.ya?ml)$/i.test(base)) {
      for (const line of clean.split(/\r\n|\r|\n/)) {
        if (/^\s*#/.test(line)) continue;
        const pgm = PG_MAJOR_IMAGE_RE.exec(line);
        if (pgm) containerReadiness.postgresMajors.add(Number(pgm[1]));
        const nm = NODE_MAJOR_IMAGE_RE.exec(line);
        if (nm) containerReadiness.nodeMajors.add(Number(nm[1]));
      }
    }
  }

  return {
    schema: 'node-pg-defense/pqc-cbom/v1',
    scannedFiles: files.length,
    algorithmsObserved: [...algorithms].sort(),
    tlsHybridGroupsObserved: [...tlsGroups].sort(),
    kmsHsmProvidersObserved: [...kmsProviders].sort(),
    kpqcAlgorithmsObserved: [...kpqcAlgorithms].sort(),
    containerReadiness: {
      postgresMajors: [...containerReadiness.postgresMajors].sort((a, b) => a - b),
      nodeMajors: [...containerReadiness.nodeMajors].sort((a, b) => a - b),
      postgresql18PlusReady:
        containerReadiness.postgresMajors.size === 0
          ? null
          : [...containerReadiness.postgresMajors].every((m) => m >= 18),
      node24PlusReady:
        containerReadiness.nodeMajors.size === 0
          ? null
          : [...containerReadiness.nodeMajors].every((m) => m >= 24),
    },
    countermeasures: buildCountermeasuresSummary({
      blindingObserved,
      nativeOpenSslObserved,
      implObserved,
      pqcContextObserved,
      shufflingObserved,
      keccakIntegrityObserved,
    }),
    pqcFindingsCount: totalPqcFindings,
    findingsByControl,
    standardsBaseline: {
      nistFinal: ['FIPS 203 (ML-KEM)', 'FIPS 204 (ML-DSA)', 'FIPS 205 (SLH-DSA)', 'SP 800-227', 'IR 8547 Final (2026-10-27)'],
      ietfFinal: ['RFC 9807', 'RFC 9814', 'RFC 9846', 'RFC 9881', 'RFC 9882', 'RFC 9909', 'RFC 9935', 'RFC 9942', 'RFC 9954', 'RFC 9964', 'RFC 9980', 'RFC 10024', 'RFC 10042', 'RFC 10073', 'RFC 10082'],
      fipsModuleReference: 'OpenSSL FIPS Provider 3.5.9 (CMVP #5586, 2026-11-13)',
      usgJointStatement20261230: 'Immediate mitigation for DSA / IKE DH 22-24 / BN254 / BLS12-381; rapid transition from standalone P-256 / Ed25519; superseding vs revocation separation',
      koreaNisDraft: 'Critical systems 2031, classical standalone disallowed 2036-01 (KpqC: SMAUG-T, NTRU+, HAETAE, AIMer)',
    },
  };
}

// ECMA-424 CycloneDX 1.6 standard JSON CBOM exporter (opt-in via --cbom-format cyclonedx-1.6).
const CYCLONEDX_ALG_METADATA = Object.freeze({
  'ML-KEM-512': { primitive: 'kem', paramSet: '512', nistLevel: 1, classicalLevel: 128, oid: '2.16.840.1.101.3.4.4.1' },
  'ML-KEM-768': { primitive: 'kem', paramSet: '768', nistLevel: 3, classicalLevel: 192, oid: '2.16.840.1.101.3.4.4.2' },
  'ML-KEM-1024': { primitive: 'kem', paramSet: '1024', nistLevel: 5, classicalLevel: 256, oid: '2.16.840.1.101.3.4.4.3' },
  'ML-DSA-44': { primitive: 'signature', paramSet: '44', nistLevel: 2, classicalLevel: 128, oid: '2.16.840.1.101.3.4.3.17' },
  'ML-DSA-65': { primitive: 'signature', paramSet: '65', nistLevel: 3, classicalLevel: 192, oid: '2.16.840.1.101.3.4.3.18' },
  'ML-DSA-87': { primitive: 'signature', paramSet: '87', nistLevel: 5, classicalLevel: 256, oid: '2.16.840.1.101.3.4.3.19' },
  'SLH-DSA': { primitive: 'signature', paramSet: 'FIPS-205', nistLevel: 1, classicalLevel: 128, oid: '2.16.840.1.101.3.4.3.20' },
  'AES-256-GCM': { primitive: 'ae', paramSet: '256', nistLevel: 5, classicalLevel: 256, oid: '2.16.840.1.101.3.4.1.46' },
  'SHA-384': { primitive: 'hash', paramSet: '384', nistLevel: 5, classicalLevel: 192, oid: '2.16.840.1.101.3.4.2.2' },
  'SHA3-256': { primitive: 'hash', paramSet: '256', nistLevel: 1, classicalLevel: 128, oid: '2.16.840.1.101.3.4.2.8' },
  X25519: { primitive: 'key-agree', paramSet: '255', nistLevel: 0, classicalLevel: 128, oid: '1.3.101.110' },
  'SCRAM-SHA-256': { primitive: 'kdf', paramSet: '256', nistLevel: 1, classicalLevel: 128, oid: null },
  pgcrypto: { primitive: 'other', paramSet: 'legacy-pg-extension', nistLevel: 0, classicalLevel: 0, oid: null },
});

const CYCLONEDX_GROUP_METADATA = Object.freeze({
  X25519MLKEM768: { ianaCodePoint: '0x11EC', nistLevel: 3, standard: 'RFC 10024' },
  SecP256r1MLKEM768: { ianaCodePoint: '0x11EB', nistLevel: 3, standard: 'RFC 10024' },
  SecP384r1MLKEM1024: { ianaCodePoint: '0x11ED', nistLevel: 5, standard: 'RFC 10024' },
  X25519Kyber768Draft00: { ianaCodePoint: '0x6399', nistLevel: 0, standard: 'deprecated-draft' },
});

function buildCycloneDxCbom(files, { toolVersion, projectName, timestamp } = {}) {
  const resolvedToolVersion = toolVersion || require('../package.json').version;
  const summary = buildCbom(files);
  const components = [];
  for (const alg of summary.algorithmsObserved) {
    const meta = CYCLONEDX_ALG_METADATA[alg] || {
      primitive: 'other',
      paramSet: 'unknown',
      nistLevel: 0,
      classicalLevel: 0,
      oid: null,
    };
    const cryptoProperties = {
      assetType: 'algorithm',
      algorithmProperties: {
        primitive: meta.primitive,
        parameterSetIdentifier: meta.paramSet,
        nistQuantumSecurityLevel: meta.nistLevel,
        classicalSecurityLevel: meta.classicalLevel,
      },
    };
    if (meta.oid) cryptoProperties.oid = meta.oid;
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': `alg:${alg.toLowerCase()}`,
      name: alg,
      cryptoProperties,
    });
  }
  for (const grp of summary.tlsHybridGroupsObserved) {
    const gmeta = CYCLONEDX_GROUP_METADATA[grp] || { ianaCodePoint: 'unknown', nistLevel: 0, standard: 'unknown' };
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': `tls-group:${grp.toLowerCase()}`,
      name: grp,
      description: `TLS 1.3 key-exchange group (${gmeta.standard}, IANA ${gmeta.ianaCodePoint})`,
      cryptoProperties: {
        assetType: 'protocol',
        protocolProperties: {
          type: 'tls',
          version: '1.3',
          cipherSuites: [{ name: grp, identifiers: [gmeta.ianaCodePoint] }],
        },
      },
    });
  }
  for (const kms of summary.kmsHsmProvidersObserved) {
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': `kms:${kms}`,
      name: kms,
      cryptoProperties: {
        assetType: 'related-crypto-material',
        relatedCryptoMaterialProperties: {
          type: 'key',
          state: 'active',
        },
      },
    });
  }
  for (const kpqc of summary.kpqcAlgorithmsObserved) {
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': `kpqc:${kpqc.toLowerCase().replace(/[^a-z0-9-]/g, '-')}`,
      name: kpqc,
      properties: [{ name: 'node-pg-defense:family', value: 'kpqc' }],
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: kpqc === 'SMAUG-T' || kpqc === 'NTRU+' ? 'kem' : 'signature',
          parameterSetIdentifier: 'KpqC-Korea',
          nistQuantumSecurityLevel: 0,
        },
      },
    });
  }
  const metadata = {
    timestamp: timestamp || new Date().toISOString(),
    tools: {
      components: [
        {
          type: 'application',
          name: 'node-pg-defense',
          version: String(resolvedToolVersion),
        },
      ],
    },
    properties: [
      { name: 'node-pg-defense:scannedFiles', value: String(summary.scannedFiles) },
      { name: 'node-pg-defense:pqcFindingsCount', value: String(summary.pqcFindingsCount) },
      { name: 'node-pg-defense:postgresql18PlusReady', value: String(summary.containerReadiness.postgresql18PlusReady) },
      { name: 'node-pg-defense:node24PlusReady', value: String(summary.containerReadiness.node24PlusReady) },
    ],
  };
  if (typeof projectName === 'string' && projectName) {
    metadata.component = { type: 'application', name: projectName };
  }
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    version: 1,
    metadata,
    components,
  };
}

// Shared marker reader for the three ePrint 2025/181 countermeasure axes.
function getBlindingAxes(text) {
  const out = { 'ntt-blinding': false, 'crt-blinding': false, 'fault-detection': false };
  if (typeof text !== 'string' || !text) return out;
  for (const axis of Object.keys(out)) out[axis] = BLINDING_AXIS_MARKERS[axis].test(text);
  return out;
}

function buildCountermeasuresSummary({
  blindingObserved,
  nativeOpenSslObserved,
  implObserved,
  pqcContextObserved,
  shufflingObserved = false,
  keccakIntegrityObserved = false,
}) {
  const source = implObserved ? 'impl' : nativeOpenSslObserved ? 'openssl' : 'unknown';
  const axisValue = (axis) => {
    if (blindingObserved && blindingObserved[axis]) return 'impl';
    if (source === 'openssl') return 'openssl';
    return pqcContextObserved ? 'missing' : 'unknown';
  };
  return {
    nttBlinding: axisValue('ntt-blinding'),
    crtBlinding: axisValue('crt-blinding'),
    faultDetection: axisValue('fault-detection'),
    // Secondary mitigation only: ePrint 2025/1956 shows shuffling alone is not CCA protection.
    shuffling: shufflingObserved ? 'impl' : 'absent',
    keccakIntegrity: keccakIntegrityObserved ? 'impl' : source === 'openssl' ? 'openssl' : 'unknown',
    source,
  };
}

// CT-KAT 9-class grader (ePrint 2026/1418). Default-deny: no entry, bare PASS, or a grade not in
// the taxonomy resolves to needs-analysis / tool-error and never to a passing claim.
function assessConstantTimeEvidence(ctEvidence = []) {
  const entries = [];
  for (const raw of Array.isArray(ctEvidence) ? ctEvidence : []) {
    if (!raw || typeof raw !== 'object') continue;
    const tool = typeof raw.tool === 'string' ? raw.tool.toLowerCase() : 'unknown';
    let grade;
    if (CT_KAT_TAXONOMY.includes(raw.grade)) grade = raw.grade;
    else if (CT_KAT_TAXONOMY.includes(raw.verdict)) grade = raw.verdict;
    else {
      const result = typeof raw.result === 'string' ? raw.result.toLowerCase() : '';
      if (CT_KAT_TAXONOMY.includes(result)) grade = result;
      else if (['fail', 'leak', 'variable', 'varlat'].includes(result)) grade = 'varlat-secret-risk';
      else if (['unavailable', 'not-run', 'skipped'].includes(result)) grade = 'unavailable';
      else if (['error', 'tool-error', 'crash'].includes(result)) grade = 'tool-error';
      else grade = 'needs-analysis';
    }
    entries.push({
      tool,
      engine: raw.engine || raw.compiler || null,
      nodeVersion: raw.nodeVersion || null,
      buildFlags: Array.isArray(raw.buildFlags) ? raw.buildFlags.map(String) : raw.buildFlags ? [String(raw.buildFlags)] : [],
      result: raw.result === undefined ? null : String(raw.result),
      grade,
      evidencePath: typeof raw.evidencePath === 'string' ? raw.evidencePath : null,
    });
  }
  let verdict;
  if (entries.length === 0) verdict = 'needs-analysis';
  else {
    verdict = 'robust';
    for (const g of CT_KAT_WORST_FIRST) {
      if (entries.some((e) => e.grade === g)) {
        verdict = g;
        break;
      }
    }
  }
  const buildSensitive = new Set(entries.map((e) => e.grade)).size > 1;
  return {
    schema: 'node-pg-defense/ct-kat-verdict/v1',
    taxonomy: [...CT_KAT_TAXONOMY],
    tools: [...CT_KAT_TOOLS],
    defaultDeny: true,
    passIsProof: false,
    entries,
    buildSensitive,
    verdict,
    claimAllowed: verdict === 'robust' && entries.length > 0 && !buildSensitive,
  };
}

// JS counterpart of CT-KAT ct-matrix: same source under Node version x flags. When the grade
// changes with --jitless/--no-opt the result is build-sensitive.
function assessJsCtMatrix({ sourceId = null, entries = [] } = {}) {
  const normalized = [];
  for (const raw of Array.isArray(entries) ? entries : []) {
    if (!raw || typeof raw !== 'object') continue;
    const flags = Array.isArray(raw.flags) ? raw.flags.map(String) : raw.flags ? [String(raw.flags)] : [];
    const one = assessConstantTimeEvidence([
      Object.assign({}, raw, { tool: raw.tool || 'ct-matrix', buildFlags: flags, engine: raw.nodeVersion || raw.engine || null }),
    ]);
    normalized.push({
      nodeVersion: raw.nodeVersion ? String(raw.nodeVersion) : null,
      flags,
      grade: one.verdict,
    });
  }
  const grades = new Set(normalized.map((e) => e.grade));
  const buildSensitive = grades.size > 1;
  let verdict = 'needs-analysis';
  if (normalized.length > 0) {
    verdict = 'robust';
    for (const g of CT_KAT_WORST_FIRST) {
      if (grades.has(g)) {
        verdict = g;
        break;
      }
    }
    if (buildSensitive) verdict = 'build-sensitive';
  }
  return {
    schema: 'node-pg-defense/js-ct-matrix/v1',
    sourceId,
    engine: 'node',
    taxonomy: [...CT_KAT_TAXONOMY],
    entries: normalized,
    buildSensitive,
    verdict,
    defaultDeny: true,
    claimAllowed: verdict === 'robust' && normalized.length > 0 && !buildSensitive,
  };
}

// Three-axis blinding / fault-detection assessment for controls 41 and 67.
// v0.27.0 adds two separate sub-fields without changing the three-axis contract:
// shuffling ('impl'|'absent', secondary mitigation only, ePrint 2025/1956) and
// keccakIntegrity ('impl'|'openssl'|'unknown', ePrint 2024/1522). Shuffle-only implementations
// keep needs-analysis with reason 'shuffle_only'.
function assessBlindingCountermeasures({ evidence = {}, native = false } = {}) {
  const axes = ['ntt-blinding', 'crt-blinding', 'fault-detection'];
  const axesEvidence = {};
  for (const axis of axes) {
    if (native) axesEvidence[axis] = 'openssl';
    else if (evidence && (evidence[axis] === true || evidence[axis] === 'impl' || evidence[axis] === 'provided')) axesEvidence[axis] = 'impl';
    else axesEvidence[axis] = 'needs-analysis';
  }
  const shuffleProvided = Boolean(
    evidence &&
      (evidence.shuffling === true ||
        evidence.shuffling === 'impl' ||
        evidence.shuffling === 'provided' ||
        evidence.shuffleOnly === true ||
        evidence['shuffle-only'] === true),
  );
  const shuffling = shuffleProvided ? 'impl' : 'absent';
  const implAxes = axes.filter((a) => axesEvidence[a] === 'impl');
  const provided = native || implAxes.length === axes.length;
  const shuffleOnly = shuffling === 'impl' && implAxes.length === 0 && !native;
  const keccakProvided = Boolean(
    evidence &&
      (evidence['keccak-integrity'] === true ||
        evidence['keccak-integrity'] === 'impl' ||
        evidence['keccak-integrity'] === 'provided' ||
        evidence.keccakIntegrity === true ||
        evidence.keccakIntegrity === 'impl'),
  );
  const keccakIntegrity = native ? 'openssl' : keccakProvided ? 'impl' : 'unknown';
  const reasons = [];
  if (!provided) {
    if (shuffleOnly) reasons.push('shuffle_only');
    if (implAxes.length < axes.length) reasons.push('missing_axes');
    if (!native && keccakIntegrity !== 'impl') reasons.push('keccak_fault_unmitigated');
  }
  return {
    schema: 'node-pg-defense/blinding-countermeasures/v1',
    axes: axesEvidence,
    source: native ? 'openssl' : axes.some((a) => axesEvidence[a] === 'impl') ? 'impl' : 'unknown',
    shuffling,
    shuffleOnly,
    keccakIntegrity,
    reason: provided ? null : shuffleOnly ? 'shuffle_only' : reasons[0] || 'missing_axes',
    reasons,
    defaultDeny: true,
    verdict: provided ? 'provided' : 'needs-analysis',
    note: native
      ? 'Native OpenSSL owns the three blinding/fault-detection axes and Keccak; physical fault injection and Keccak loop-abort resistance are implementation/hardware concerns this tool does not verify (ePrint 2024/1522).'
      : null,
  };
}

module.exports = {
  inspectPqcSecurity,
  buildCbom,
  buildCycloneDxCbom,
  assessConstantTimeEvidence,
  assessJsCtMatrix,
  assessBlindingCountermeasures,
  CT_KAT_TAXONOMY,
  CT_KAT_TOOLS,
  DRAFT_KYBER_GROUP_RE,
  MLKEM_GROUP_RE,
  DRAFT_PQC_ALG_RE,
};
