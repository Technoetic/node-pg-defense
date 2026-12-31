# PQC 키트 사용법 (`lib/pqc-kit.cjs`)

**이 키트는 외부 암호 전문가의 감사를 받지 않았습니다.** (This kit has not been audited by an outside cryptographer.)

`lib/pqc-kit.cjs`는 의존성 없는 파일 하나입니다. 테넌트 키 감싸기, 서명 토큰(JWT), 백업, 키 캐시처럼 PostgreSQL을 쓰는 서비스에서 되풀이되는 일을 Node.js 내장 `node:crypto`의 ML-KEM(FIPS 203)·ML-DSA(FIPS 204)·SLH-DSA(FIPS 205)로 합니다. 알고리즘 계산은 Node.js와 OpenSSL이 하고, 키트는 입력을 어떻게 묶고 무엇을 꼭 확인할지를 맡습니다.

- [1. 다른 도구가 나은 경우](#1-다른-도구가-나은-경우)
- [2. 함수 목록](#2-함수-목록)
- [3. 사용 예](#3-사용-예)
- [4. 꼭 지킬 규칙](#4-꼭-지킬-규칙)
- [5. 한계](#5-한계)
- [6. v0.31.0에서 옮기기](#6-v0310에서-옮기기)

## 1. 다른 도구가 나은 경우

다음에 해당하면 이 키트를 쓰지 마십시오.

- **JWT만 필요합니다.** [jose](https://github.com/panva/jose)처럼 꾸준히 관리되는 라이브러리를 쓰십시오. jose는 [6.1.0(2025-08-27)](https://github.com/panva/jose/blob/main/CHANGELOG.md)부터 ML-DSA를 지원합니다.
- **키를 KMS나 HSM에 둘 수 있습니다.** 그쪽을 쓰십시오. 이 키트는 개인키를 프로세스 메모리에서 다루며 키 보관, 접근 기록, 교체 일정은 맡지 않습니다. KMS가 없을 때 키를 파일로 저장하는 방법은 [3.3](#33-키-쌍을-한-번-만들어-저장하기)에 있습니다.
- **다른 프로그램과 암호문을 주고받아야 합니다.** 하이브리드 KEM, 봉투, 디렉터리 항목, 백업, 복합 서명, 실험적 PQ-JWE(`draft-ietf-jose-hpke-pq-pqt-02`) 형식은 이 프로젝트가 정한 것이라 다른 도구가 읽지 못합니다. 변형 이름 `X25519MLKEM768`은 TLS 그룹 이름과 같지만 키를 섞는 방법이 다릅니다. HPKE 함수는 RFC 9180과 `draft-ietf-hpke-pq`, JWT 함수는 RFC 9964, DPoP 함수는 RFC 9449 형식을 따릅니다.
- **큰 파일을 흘려 보내며 암호화해야 합니다.** 단일 버퍼 백업 함수(`wrapBackupArtifact`)는 자료 전체를 메모리에 올립니다. v0.33.0에서 추가된 `sealBackupStream` / `openVerifiedBackupStream`은 CRYPTO 2015 STREAM 청크 암호화와 RFC 9162 머클 루트로 청크 단위 스트리밍을 지원합니다([§5](#5-한계)). 다만 호환 도구가 없는 이 프로젝트 전용 형식입니다.
- **인증받은 암호 모듈이 필요합니다.** 이 키트는 FIPS 140 인증 모듈이 아닙니다.

## 2. 함수 목록

| 하는 일 | 함수 (†는 `await` 필수) | 설명 |
| --- | --- | --- |
| 실행 환경 확인 | `isNativePqcSupported`, `requirePqSignatureApi` | 앞의 것은 KEM까지 쓸 수 있는지 `true`/`false`로 답합니다. 뒤의 것은 서명 API가 없으면 오류를 냅니다. |
| 받는 쪽 키 | `generateHybridKemKeyPair`†, `importSeededKeyPair`, `verifyKeyPairConsistency` | `X25519MLKEM768`/`X25519MLKEM1024` 및 FIPS 140-3/CNSA 2.0용 `SecP256r1MLKEM768`/`SecP384r1MLKEM1024` 키 쌍을 만들고, 시드에서 키를 복원합니다. 마지막 함수는 개인키와 공개키가 한 쌍이면 `true`, 아니면 `false`를 돌려줍니다. 만든 키를 저장하는 방법은 [3.3](#33-키-쌍을-한-번-만들어-저장하기)에 있습니다. |
| 키 지문 | `keyFingerprintSha256` | 공개키 하나 또는 공개키 묶음에서 지문을 직접 계산합니다. 묶음에 적힌 지문은 읽지 않습니다. |
| 시드 검사·에스크로 | `assertSeedEntropy`, `splitPqcSeed`, `combinePqcSeed` | 첫 함수는 눈에 띄게 망가진 시드만 걸러 냅니다(엔트로피를 재지 않음). 뒤 둘은 룩업 테이블 없는 상수시간 비트 연산 `GF(2^8)` Shamir `t-of-n`으로 FIPS 203/204 `raw-seed`(32/64B)를 SHA-384 커밋먼트와 함께 분할·복원합니다. |
| 공유 비밀 만들기 | `hybridEncapsulate`†, `hybridDecapsulate`, `assertValidX25519Point`, `assertValidEcPoint` | 아래 함수들이 쓰는 부품입니다. `assertValidX25519Point`와 `assertValidEcPoint`(SEC1 비압축 P-256/P-384 곡선 검증)는 유효하지 않은 점을 거절합니다. `hybridDecapsulate`는 암호문이 바뀌어도 오류 없이 다른 비밀을 돌려줍니다. |
| 키 디렉터리 | `signKeyDirectoryEntry`†, `verifyKeyDirectoryEntry`† | "이 공개키는 이 테넌트의 이 키"라는 항목에 서명하고 확인합니다. 확인 함수는 `{ ok, reason }`을 돌려줍니다. |
| 테넌트 키 감싸기 | `wrapTenantDekForDirectoryEntry`†, `wrapTenantDek`†, `unwrapTenantDek` | 데이터 암호화 키(DEK) 32바이트를 받는 쪽 공개키로 감싸고 엽니다. 첫 번째 함수는 디렉터리 확인과 감싸기를 한 번에 합니다. |
| 값 암호화·블라인드 인덱스 | `encryptEnvelope`, `decryptEnvelope`, `ctxCommitTag`, `deriveBlindIndexKey`, `computeBlindIndex`, `computeRotationBlindIndexes` | DEK로 값을 암호화하고 표·행·열·키 버전에 묶습니다. 블라인드 인덱스 3종은 암호화 열의 평문 없는 동등 검색용 키 기반 HMAC-SHA384 또는 저엔트로피용 `scrypt-sha384` 인덱스와 키 교체(rotation) 다중 에포크 조회 값을 생성합니다. |
| 메시지 한 건 암호화·실험적 PQ-JWE | `hpkeSeal`, `hpkeOpen`, `hpkeSealAuthenticated`†, `hpkeOpenAuthenticated`†, `sealPqJwe`, `openPqJwe` | ML-KEM HPKE 기본 모드, Encrypt-then-Sign 송신자 인증 모드, 그리고 실험적 `draft-ietf-jose-hpke-pq-pqt-02` 통합 PQ-JWE(비표준 초안, `experimental: true`)입니다. |
| 서명 | `signPqAsync`†, `verifyPqAsync`† | ML-DSA·SLH-DSA 서명입니다. 난수를 섞는 방식만 쓰고, 서명한 뒤 스스로 확인합니다. `verifyPqAsync`는 서명이 맞으면 `true`, 틀리면 `false`를 돌려줍니다. |
| 복합 서명 | `generateCompositeSignKeyPair`†, `signCompositePqAsync`†, `verifyCompositePqAsync`† | `MLDSA65-Ed25519`·`MLDSA87-Ed25519` 및 RFC 10073/10082 `MLDSA65-ECDSA-P384`·`MLDSA87-ECDSA-P384` 하이브리드 복합 서명입니다. BUFF 도메인 분리 프리메시지와 엄격한 AND 검증(둘 다 통과해야 참)을 강제합니다. |
| JWT·DPoP | `signPqJwt`†, `verifyPqJwt`†, `exportAkpJwk`, `computeAkpJwkThumbprint`, `signPqDpopProof`†, `verifyPqDpopProof`†, `assertFullySpecifiedPqAlg` | RFC 9964 ML-DSA JWT, RFC 7638 AKP JWK 지문(`jkt`), RFC 9449 ML-DSA DPoP 송신자 구속 증명(`dpop+jwt`, `htm`/`htu`/`ath`/`nonce`/리플레이 차단)을 처리하며 RFC 9864 다형성 알고리즘(`EdDSA` 등)을 거절합니다. |
| 세션 쿠키 | `generateOpaqueSessionToken`, `hashOpaqueSessionToken`, `verifyOpaqueSessionToken` | ML-DSA 토큰은 쿠키 한도(4,096바이트)를 넘을 수 있어, 쿠키에는 짧은 난수 토큰을 둡니다. 마지막 함수는 쿠키의 토큰이 저장해 둔 해시와 맞으면 `true`, 틀리면 `false`를 돌려줍니다. |
| 백업 | `wrapBackupArtifact`†, `signBackupArtifact`†, `openVerifiedBackupArtifact`† | 암호화하고, 서명하고, 서명을 확인한 뒤에 엽니다. |
| 백업 (스트리밍) | `sealBackupStream`†, `openVerifiedBackupStream`† | CRYPTO 2015 STREAM(청크별 12 B 논스 + CTX 키 커밋)과 증분 RFC 9162 머클 프런티어로 대용량 백업을 청크 단위(`O(chunkSize + log chunkCount)` 메모리)로 암호화·서명·검증합니다. 누락·재정렬·잘림·후속 프레임을 거절합니다. |
| 백업 (나누어 하기) | `verifyBackupArtifact`†, `unwrapBackupArtifact` | 서명 확인과 열기를 따로 합니다. 앞의 것은 서명이 맞으면 `true`, 틀리면 `false`를 돌려주고, 뒤의 것은 서명을 보지 않습니다. |
| 투명성 로그 (`lib/pqc-transparency.cjs`) | `AntiRollbackLog`, `signCheckpoint`†, `verifyCheckpoint`†, `verifyCheckpointExtension`† | 별도 무의존 모듈로 RFC 9162 포함·일관성 증명과 C2SP 형식 ML-DSA/복합 서명 체크포인트를 검증해 롤백·분할 뷰를 탐지합니다. |
| 키 캐시 | `ZeroizingDekCache` | DEK를 정한 시간만 메모리에 두고, 내보낼 때 0으로 덮어씁니다. |
| PostgreSQL·수명주기·연결 가드 | `buildPg18PqcDdl`, `canTransitionKeyState`, `evaluateSigningKeyAtTime`, `assertSafePgStartupConfig` | PQC 테이블·트리거(옵션: `includeEcHybrids`, `withBlindIndex`, `withRls`, `withTransparencyLog`) DDL 생성, 암호화/서명 키 상태(정기 대체 `superseded` vs 침해 폐기 `revoked` 분리) 평가, `pg-protocol` NUL 바이트 시작 파라미터 주입(`CVE-2026-142201`) 런타임 차단을 제공합니다. |
| 상수 | `HYBRID_VARIANTS`, `HPKE_KEMS`, `HPKE_AEADS`, `PQ_JWE_DRAFT`, `PQ_JWE_ALGS`, `PQ_JWT_ALGS`, `COMPOSITE_SIG_VARIANTS`, `BACKUP_STREAM_SCHEMA`, `SHAMIR_SHARE_SCHEMA`, `KEY_LIFECYCLE_STATES`, `SIGNING_KEY_LIFECYCLE_STATES` | 지원하는 알고리즘·초안·스키마·키 상태 이름과 크기입니다. |

**†가 붙은 함수는 반드시 `await`를 붙여 부르십시오.** 이 함수들은 답 대신 Promise를 먼저 돌려줍니다. `if (!kit.verifyBackupArtifact(...))`처럼 `await`를 빠뜨리면 서명이 틀려도 늘 통과합니다. `if`는 Promise를 언제나 참으로 보기 때문입니다. `verifyPqAsync`도 같습니다.

확인에 실패했을 때 `verifyPqAsync`, `verifyCompositePqAsync`, `verifyBackupArtifact`, `verifyOpaqueSessionToken`, `verifyKeyPairConsistency`는 `false`를, `verifyKeyDirectoryEntry`는 `{ ok: false, reason }`을 돌려주고, 나머지는 오류를 던집니다. **이 여섯 함수는 서명이나 값이 틀렸을 때 오류를 내지 않으니 돌려받은 값을 꼭 확인하십시오.** 상태 평가 함수 `evaluateSigningKeyAtTime`도 폐기된 키에서 오류 대신 `{ canSignNow, canVerifyHistorical, reason }` 평가 객체를 돌려줍니다. 다만 `verifyPqAsync`는 서명이나 데이터가 아예 없으면 `PQC_INVALID_INPUT` 오류를 냅니다. 예를 들어 `verifyOpaqueSessionToken`의 답을 보지 않는 로그인 코드는 지어낸 쿠키도 통과시킵니다.

키트가 거절하며 던지는 오류에는 `PQC_`로 시작하는 `code`가 있습니다. 암호문이 바뀌거나 잘렸으면 `PQC_AUTHENTICATION_FAILED`, 봉투를 다른 키나 다른 행의 값으로 열면 `PQC_COMMITMENT_MISMATCH`입니다. `hpkeOpen`은 키, `aad`, `info`가 다를 때도 `PQC_AUTHENTICATION_FAILED`를 냅니다. 옵션 자리에 `null`을 넘기는 것처럼 호출 자체가 틀리면 `PQC_` 코드가 없는 Node.js의 `TypeError`가 나올 수도 있습니다. 모르는 오류도 실패로 다루십시오.

## 3. 사용 예

`lib/pqc-kit.cjs`를 같은 폴더에 `pqc-kit.cjs`로 복사한 상태를 기준으로 합니다. 첫 줄에 파일 이름이 적힌 블록은 그 이름으로 저장하십시오. 이 문서의 코드 블록은 저장소 시험(`test/pqc-kit-v032.test.cjs`)이 문서에서 꺼내 그대로 실행합니다. 시험에서는 PostgreSQL 드라이버 자리에 그 동작을 흉내 내는 짧은 코드를 넣습니다.

### 3.1 테넌트 키 감싸기 (디렉터리 확인 포함)

```js
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const kit = require('./pqc-kit.cjs');

async function main() {
  // 받는 쪽: 키 쌍을 만듭니다. privateBundle을 저장하는 방법은 3.3에 있습니다.
  const recipient = await kit.generateHybridKemKeyPair('X25519MLKEM768');

  // 디렉터리: 그 공개키가 정말 acme의 kek-1인지 다른 경로로 확인한 뒤 서명합니다.
  const directory = crypto.generateKeyPairSync('ml-dsa-65');
  const signedEntry = await kit.signKeyDirectoryEntry(directory.privateKey, {
    tenantId: 'acme',
    keyId: 'kek-1',
    variant: recipient.publicBundle.variant,
    publicKeyFingerprint: kit.keyFingerprintSha256(recipient.publicBundle),
  });

  // 감싸는 쪽: 서명된 항목을 확인하고, 확인한 바로 그 키로 DEK를 감쌉니다.
  const dek = crypto.randomBytes(32);
  const binding = { tenantId: 'acme', epoch: 1, keyId: 'kek-1' };
  const wrapped = await kit.wrapTenantDekForDirectoryEntry({
    directoryVerifyPublicKey: directory.publicKey,
    signedEntry,
    recipientPublicBundle: recipient.publicBundle,
    dek,
    ...binding,
  });

  // 누가 공개키를 바꿔 넣으면 감싸지 않습니다.
  const attacker = await kit.generateHybridKemKeyPair('X25519MLKEM768');
  await assert.rejects(
    kit.wrapTenantDekForDirectoryEntry({
      directoryVerifyPublicKey: directory.publicKey, signedEntry, recipientPublicBundle: attacker.publicBundle, dek, ...binding,
    }),
    { code: 'PQC_DIRECTORY_REJECTED', reason: 'fingerprint_mismatch' },
  );

  // 여는 쪽: 감쌀 때와 같은 tenantId, epoch, keyId를 주어야 열립니다.
  const opened = kit.unwrapTenantDek(recipient.privateBundle, wrapped, binding);
  assert.ok(opened.equals(dek));
  assert.throws(() => kit.unwrapTenantDek(recipient.privateBundle, wrapped, { ...binding, tenantId: 'other' }), {
    code: 'PQC_COMMITMENT_MISMATCH',
  });

  // DEK로 값을 암호화합니다. 표, 행, 열, 키 버전이 달라지면 열리지 않습니다.
  const cell = { table: 'customers', rowId: '42', column: 'tax_id', keyVersion: 'kek-1/1' };
  const envelope = kit.encryptEnvelope({ dek: opened, plaintext: '예시 값', ...cell });
  assert.equal(kit.decryptEnvelope({ dek: opened, envelope, ...cell }).toString('utf8'), '예시 값');
  dek.fill(0);
  opened.fill(0);
}

main();
```

### 3.2 JWT

```js
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const kit = require('./pqc-kit.cjs');

async function main() {
  const login = crypto.generateKeyPairSync('ml-dsa-65');

  // aud는 토큰을 받을 서비스의 이름입니다. 빠지면 여기서 오류가 납니다.
  const { token } = await kit.signPqJwt(
    { iss: 'https://login.example', sub: 'user-1', aud: 'orders-api' },
    login.privateKey,
    { alg: 'ML-DSA-65', kid: 'login-2026-12', expiresInSeconds: 900 },
  );

  // 받는 서비스는 자기 이름을 audience에 적습니다. 발급자도 확인하려면 issuer를 적습니다.
  const options = { algorithms: ['ML-DSA-65'], audience: 'orders-api', issuer: 'https://login.example' };
  const { payload } = await kit.verifyPqJwt(token, login.publicKey, options);
  assert.equal(payload.sub, 'user-1');

  // 다른 서비스에 온 토큰은 서명이 맞아도 거절합니다.
  await assert.rejects(kit.verifyPqJwt(token, login.publicKey, { ...options, audience: 'billing-api' }), {
    code: 'PQC_AUDIENCE_MISMATCH',
  });
}

main();
```

### 3.3 키 쌍을 한 번 만들어 저장하기

`generateHybridKemKeyPair`가 만든 개인키는 그 프로세스의 메모리에만 있습니다. **저장하지 않으면 프로세스가 끝날 때 사라지고, 그 키로 감싼 DEK와 백업은 아무도 열 수 없습니다.**

- 키 쌍은 한 번만 만듭니다. 백업할 때마다 새로 만들면 앞의 백업은 새 키로 열리지 않습니다. 키를 바꾼 뒤에도 옛 키로 만든 백업이 남아 있는 동안은 옛 개인키를 보관하십시오.
- `JSON.stringify(privateBundle)`로는 저장되지 않습니다. JSON에서 키 객체는 빈 `{}`가 됩니다. 키트가 만든 묶음은 이때 `PQC_KEY_NOT_SERIALIZABLE` 오류를 내지만, `{ ...privateBundle }`처럼 복사한 객체는 오류 없이 키를 잃습니다. 아래처럼 PEM으로 내보내십시오. 키를 PEM으로 바꾸는 함수를 `JSON.stringify`의 둘째 인자로 주던 코드도 같은 오류를 만납니다. 그 코드는 `JSON.stringify({ ...privateBundle }, 함수)`로 바꾸면 전처럼 동작합니다.
- 개인키 파일은 암호로 잠급니다. 사람이 외우는 암호는 쓰지 마십시오. Node.js가 파일을 잠글 때 하는 계산이 가벼워(24.22.1에서 PBKDF2 2,048회) 파일을 가져간 사람이 빠르게 맞혀 볼 수 있습니다. `crypto.randomBytes(32).toString('base64')`로 만든 난수를 쓰고, 파일과 다른 곳에 보관하십시오.
- 첫 백업을 만든 날 [되돌리기](#34-백업-암호화와-서명)를 한 번 해 보십시오. 그 전에는 열리는 백업이 있다고 볼 수 없습니다.

아래는 백업에 쓸 키를 만드는 예입니다. DEK를 감싸는 키 쌍도 같은 방법으로 저장합니다.

```js
// make-keys.cjs: 한 번만 실행합니다
const crypto = require('node:crypto');
const fs = require('node:fs');
const kit = require('./pqc-kit.cjs');

// 개인키를 암호로 잠근 PKCS#8 PEM으로 내보내는 옵션입니다. Node.js는 빈 암호도 받으므로 여기서 막습니다.
function lockedWith(name) {
  const passphrase = process.env[name];
  if (!passphrase) throw new Error(`환경 변수 ${name}에 암호를 넣으십시오.`);
  return { type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase };
}

async function main() {
  const restoreLock = lockedWith('RESTORE_KEY_PASSPHRASE');
  const signerLock = lockedWith('SIGNER_KEY_PASSPHRASE');
  const { variant, publicBundle, privateBundle } = await kit.generateHybridKemKeyPair('X25519MLKEM1024');
  const signer = crypto.generateKeyPairSync('ml-dsa-65');
  const raw = (publicKey) => publicKey.export({ format: 'raw-public' });

  const files = {
    // 백업을 여는 개인키 둘. 잠근 PEM으로 적습니다.
    'restore-private.json': JSON.stringify({
      variant,
      mlkem: privateBundle.mlkemPrivateKey.export(restoreLock),
      x25519: privateBundle.x25519PrivateKey.export(restoreLock),
    }),
    // 백업을 암호화하는 공개키 둘. 원시 바이트를 이어 붙입니다.
    'restore-public.json': JSON.stringify({
      variant,
      publicKey: Buffer.concat([raw(publicBundle.mlkemPublicKey), raw(publicBundle.x25519PublicKey)]).toString('base64'),
    }),
    // 백업에 서명하는 키 쌍
    'signer-private.pem': signer.privateKey.export(signerLock),
    'signer-public.pem': signer.publicKey.export({ type: 'spki', format: 'pem' }),
  };
  // 하나라도 이미 있으면 아무것도 쓰지 않습니다. 쓰던 개인키를 덮어쓰면 앞의 백업을 열 수 없습니다.
  for (const file of Object.keys(files)) {
    if (fs.existsSync(file)) throw new Error(`${file} 파일이 이미 있습니다.`);
  }
  for (const [file, text] of Object.entries(files)) fs.writeFileSync(file, text, { flag: 'wx', mode: 0o600 });
}

main();
```

| 파일 | 두는 곳 |
| --- | --- |
| `restore-private.json` | 복원하는 쪽에만 둡니다. 이 파일이나 그 암호를 잃으면 백업을 열 수 없으므로, 안전한 다른 곳에 사본을 하나 더 둡니다. |
| `restore-public.json`, `signer-private.pem` | 백업하는 서버에 둡니다. 백업 저장소에는 두지 않습니다. 누가 `restore-public.json`을 바꾸면 그 사람의 키로 암호화되므로 아무나 쓰지 못하게 합니다. |
| `signer-public.pem` | 복원하는 쪽에 둡니다. 누가 이 파일을 바꾸면 그 사람이 서명한 가짜 백업이 통과하므로, 이 파일도 아무나 쓰지 못하게 합니다. |

파일 권한 `0o600`은 Windows에서는 다른 사용자를 막지 못합니다. 폴더 권한으로 막으십시오.

### 3.4 백업: 암호화와 서명

암호화는 내용을 숨길 뿐 누가 만들었는지는 알려 주지 않습니다. 공개키를 가진 사람은 누구나 열리는 백업을 만들 수 있으므로 **백업에는 암호화와 서명이 둘 다 필요합니다.** 되돌릴 때는 **서명을 먼저 확인하고, 맞을 때만 엽니다.** 아래 두 파일은 3.3에서 저장한 키를 읽어 씁니다.

`backup.cjs`의 `toPublicBundle`은 저장해 둔 공개키 바이트를 키트가 받는 공개키 묶음으로 되돌립니다. 3.6의 `pqc_recipient_keys` 표에서 읽은 하이브리드 공개키에도 그대로 쓸 수 있습니다.

```js
// backup.cjs: 백업할 때마다 실행합니다
const crypto = require('node:crypto');
const fs = require('node:fs');
const kit = require('./pqc-kit.cjs');

// bytes: ML-KEM 공개키의 원시 바이트 뒤에 X25519 공개키 32바이트를 붙인 것
function toPublicBundle(variant, bytes) {
  const { mlkemAlg, mlkemPubBytes } = kit.HYBRID_VARIANTS[variant];
  const load = (key, asymmetricKeyType) => crypto.createPublicKey({ key, format: 'raw-public', asymmetricKeyType });
  return {
    variant,
    mlkemPublicKey: load(bytes.subarray(0, mlkemPubBytes), mlkemAlg),
    x25519PublicKey: load(bytes.subarray(mlkemPubBytes), 'x25519'),
  };
}

async function main() {
  const { variant, publicKey } = JSON.parse(fs.readFileSync('restore-public.json', 'utf8'));
  const recipientPublicBundle = toPublicBundle(variant, Buffer.from(publicKey, 'base64'));
  const signerPrivateKey = crypto.createPrivateKey({
    key: fs.readFileSync('signer-private.pem'), passphrase: process.env.SIGNER_KEY_PASSPHRASE,
  });

  // 암호화한 묶음 전체에 서명합니다. backupId는 파일 이름으로도 쓰므로 백업마다 다르게 주십시오.
  const backupId = 'orders-2026-12-26-part-001';
  const wal = Buffer.from('WAL 조각의 바이트');
  const bundle = await kit.wrapBackupArtifact(recipientPublicBundle, wal, { backupId, walStartLsn: '0/3000060' });
  const signature = await kit.signBackupArtifact(signerPrivateKey, bundle);

  // 암호문은 그대로 .bin에, 나머지는 .json에 적습니다. Buffer.from은 위에서 await를 빠뜨렸을 때 오류를 냅니다.
  const { ciphertext, ...payload } = bundle.payload;
  const rest = JSON.stringify({ bundle: { ...bundle, payload }, signature: Buffer.from(signature) });
  // wx: 같은 이름의 백업이 이미 있으면 덮어쓰지 않고 오류를 냅니다.
  fs.writeFileSync(`${backupId}.bin`, ciphertext, { flag: 'wx' });
  fs.writeFileSync(`${backupId}.json`, rest, { flag: 'wx' });
}

main();
```

`.bin`만 있고 같은 이름의 `.json`이 없으면 두 파일을 쓰는 사이에 멈춘 것입니다. 푸는 데 필요한 값과 서명이 `.json`에 있으므로 그 `.bin`만으로는 되돌릴 수 없습니다. 지우고 백업을 다시 만드십시오.

`openVerifiedBackupArtifact`는 서명이 맞을 때만 그 묶음을 열어 원문을 `Buffer`로 돌려줍니다. `backupId`에는 찾는 백업의 이름을 적습니다. 같은 키로 서명한 다른 백업도 서명은 맞기 때문입니다.

```js
// restore.cjs: 되돌릴 때 복원하는 쪽에서 실행합니다
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const kit = require('./pqc-kit.cjs');

async function main() {
  // 잠근 PEM 둘을 열어 개인키 묶음을 되살립니다.
  const saved = JSON.parse(fs.readFileSync('restore-private.json', 'utf8'));
  const unlock = (key) => crypto.createPrivateKey({ key, passphrase: process.env.RESTORE_KEY_PASSPHRASE });
  const recipientPrivateBundle = {
    variant: saved.variant, mlkemPrivateKey: unlock(saved.mlkem), x25519PrivateKey: unlock(saved.x25519),
  };
  const signerPublicKey = crypto.createPublicKey(fs.readFileSync('signer-public.pem'));

  // JSON에서 읽은 짧은 Buffer들을 되살리고 암호문을 붙인 다음, 서명을 확인하고 엽니다.
  const backupId = 'orders-2026-12-26-part-001';
  const reviveBuffers = (key, value) => (value && value.type === 'Buffer' ? Buffer.from(value.data) : value);
  const { bundle, signature } = JSON.parse(fs.readFileSync(`${backupId}.json`, 'utf8'), reviveBuffers);
  bundle.payload.ciphertext = fs.readFileSync(`${backupId}.bin`);
  const request = { signerPublicKey, signature, recipientPrivateBundle, bundle, backupId };
  const wal = await kit.openVerifiedBackupArtifact(request);
  assert.equal(wal.toString('utf8'), 'WAL 조각의 바이트');

  // 공개키만으로 만든 가짜 백업도 열리기는 합니다. 서명을 확인해야 걸러집니다.
  const publicBundle = {
    variant: saved.variant,
    mlkemPublicKey: crypto.createPublicKey(recipientPrivateBundle.mlkemPrivateKey),
    x25519PublicKey: crypto.createPublicKey(recipientPrivateBundle.x25519PrivateKey),
  };
  const forged = await kit.wrapBackupArtifact(publicBundle, '가짜', { backupId: request.backupId });
  assert.equal(kit.unwrapBackupArtifact(recipientPrivateBundle, forged).toString('utf8'), '가짜');
  await assert.rejects(kit.openVerifiedBackupArtifact({ ...request, bundle: forged }), { code: 'PQC_INVALID_SIGNATURE' });
}

main();
```

**암호문을 JSON에 넣지 마십시오. 만들 때는 오류가 없지만 되돌리지 못합니다.** JSON은 `Buffer`를 숫자 배열로 적고, `JSON.parse`는 그 숫자 하나마다 `reviveBuffers`를 부릅니다. 암호문까지 JSON에 넣은 시험에서 24 MiB를 되돌리는 데 32초와 메모리 3 GiB가 들었고, 32 MiB는 15분이 지나도 끝나지 않았습니다. 위처럼 나누면 128 MiB를 2~3초에 되돌립니다. 이미 JSON에 넣어 저장한 백업은 잃은 것이 아닙니다. `reviveBuffers` 없이 `JSON.parse`로 읽고 `{ type: 'Buffer', data }` 자리마다 `Buffer.from(data)`를 넣으면 열립니다.

### 3.5 DEK 캐시

```js
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const kit = require('./pqc-kit.cjs');

const cache = new kit.ZeroizingDekCache({ maxEntries: 100, ttlMs: 60_000 });

const dek = crypto.randomBytes(32); // 실제로는 unwrapTenantDek의 결과입니다
cache.set('acme/1', dek);
dek.fill(0); // 캐시는 사본을 가지므로 원본은 바로 지웁니다

const copy = cache.get('acme/1'); // 없거나 시간이 지났으면 null입니다
const cell = { table: 'customers', rowId: '42', column: 'tax_id', keyVersion: 'kek-1/1' };
try {
  const envelope = kit.encryptEnvelope({ dek: copy, plaintext: '예시 값', ...cell });
  assert.equal(envelope.ciphertext.length, Buffer.byteLength('예시 값'));
} finally {
  copy.fill(0); // get이 준 사본은 부른 쪽이 지웁니다
}

// 서버를 끌 때: 남은 키를 모두 지우고 타이머를 멈춥니다.
cache.dispose();
assert.equal(cache.get('acme/1'), null);
```

### 3.6 PostgreSQL에 저장하고 읽기

`buildPg18PqcDdl()`은 표 세 개와 트리거 하나를 만드는 SQL을 돌려줍니다. 감싼 DEK는 `pqc_key_lifecycle`, 받는 쪽 공개키와 디렉터리 서명은 `pqc_recipient_keys`, 암호화한 값은 `pqc_envelopes`에 넣습니다. SQL은 한 트랜잭션으로 실행하십시오. 아래 예처럼 `query()` 한 번에 넘기거나, 파일로 저장했다면 `psql -1 -v ON_ERROR_STOP=1 -f 파일`을 씁니다. `psql -f`만 쓰면 오류가 난 뒤에도 다음 문장으로 넘어가 일부만 만들어질 수 있습니다. 아래 예는 `pg` 드라이버와 환경 변수 `DATABASE_URL`이 필요합니다.

```js
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { Client } = require('pg');
const kit = require('./pqc-kit.cjs');

async function main() {
  const db = new Client({ connectionString: process.env.DATABASE_URL });
  await db.connect();
  try {
    await db.query(kit.buildPg18PqcDdl()); // 스키마를 만들 수 있는 역할로 한 번 실행합니다

    // 저장: 감싼 DEK
    const recipient = await kit.generateHybridKemKeyPair();
    const dek = crypto.randomBytes(32);
    const binding = { tenantId: 'acme', epoch: '1', keyId: 'kek-1' };
    const { encapsulation, wrapped } = await kit.wrapTenantDek(recipient.publicBundle, dek, binding);
    await db.query(
      `INSERT INTO pqc_vault.pqc_key_lifecycle
         (tenant_id, key_id, epoch, state, retire_after, public_key_fingerprint, kem_variant,
          mlkem_ciphertext, x25519_ephemeral_public,
          wrap_version, wrap_alg, wrap_iv, wrapped_dek, wrap_auth_tag, wrap_commit_tag)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)`,
      [
        binding.tenantId, binding.keyId, binding.epoch, 'ACTIVE', new Date(Date.now() + 90 * 86_400_000),
        Buffer.from(kit.keyFingerprintSha256(recipient.publicBundle), 'hex'), encapsulation.variant,
        encapsulation.mlkemCiphertext, encapsulation.x25519EphemeralPublic,
        wrapped.version, wrapped.alg, wrapped.iv, wrapped.ciphertext, wrapped.authTag, wrapped.commitTag,
      ],
    );

    // 저장: 그 DEK로 암호화한 값. 같은 칸을 다시 저장하면 앞의 값을 바꿉니다.
    const cell = { table: 'customers', rowId: '42', column: 'tax_id' };
    const saveValue = async (plaintext) => {
      const sealed = kit.encryptEnvelope({ dek, plaintext, ...cell, keyVersion: 'kek-1/1' });
      await db.query(
        `INSERT INTO pqc_vault.pqc_envelopes
           (id, tenant_id, key_id, epoch, table_name, row_id, column_name, key_version,
            envelope_version, alg, iv, ciphertext, auth_tag, commit_tag)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
         ON CONFLICT (tenant_id, table_name, row_id, column_name) DO UPDATE SET
           key_id = EXCLUDED.key_id, epoch = EXCLUDED.epoch, key_version = EXCLUDED.key_version,
           envelope_version = EXCLUDED.envelope_version, alg = EXCLUDED.alg, iv = EXCLUDED.iv,
           ciphertext = EXCLUDED.ciphertext, auth_tag = EXCLUDED.auth_tag, commit_tag = EXCLUDED.commit_tag`,
        [
          crypto.randomUUID(), binding.tenantId, binding.keyId, binding.epoch, cell.table, cell.rowId, cell.column,
          sealed.keyVersion, sealed.version, sealed.alg, sealed.iv, sealed.ciphertext, sealed.authTag, sealed.commitTag,
        ],
      );
    };
    await saveValue('처음 값');
    await saveValue('예시 값');
    dek.fill(0);

    // 읽기: 테넌트, 표, 행, 열은 요청에서 이미 아는 값을 씁니다. 행에 적힌 값은 믿지 않습니다.
    const tenantId = 'acme';
    const readValue = async () => {
      const { rows: [value] } = await db.query(
        `SELECT * FROM pqc_vault.pqc_envelopes
         WHERE tenant_id = $1 AND table_name = $2 AND row_id = $3 AND column_name = $4`,
        [tenantId, cell.table, cell.rowId, cell.column],
      );
      const { rows: [key] } = await db.query(
        'SELECT * FROM pqc_vault.pqc_key_lifecycle WHERE tenant_id = $1 AND key_id = $2 AND epoch = $3',
        [tenantId, value.key_id, value.epoch],
      );
      // 키트는 상태를 보지 않습니다. 열어도 되는 키인지 여기서 확인합니다.
      if (key.state !== 'ACTIVE' && key.state !== 'DECRYPT_ONLY') {
        throw new Error(`${key.state} 상태의 키로는 열지 않습니다.`);
      }
      const opened = kit.unwrapTenantDek(
        recipient.privateBundle,
        {
          encapsulation: {
            variant: key.kem_variant, mlkemCiphertext: key.mlkem_ciphertext, x25519EphemeralPublic: key.x25519_ephemeral_public,
          },
          wrapped: {
            version: key.wrap_version, alg: key.wrap_alg, keyVersion: key.key_id,
            iv: key.wrap_iv, ciphertext: key.wrapped_dek, authTag: key.wrap_auth_tag, commitTag: key.wrap_commit_tag,
          },
        },
        { tenantId, epoch: value.epoch, keyId: value.key_id },
      );
      try {
        const plain = kit.decryptEnvelope({
          dek: opened,
          envelope: {
            version: value.envelope_version, alg: value.alg, keyVersion: value.key_version,
            iv: value.iv, ciphertext: value.ciphertext, authTag: value.auth_tag, commitTag: value.commit_tag,
          },
          ...cell,
          keyVersion: value.key_version,
        });
        return plain.toString('utf8');
      } finally {
        opened.fill(0);
      }
    };
    assert.equal(await readValue(), '예시 값');

    // 키 상태: 폐기한 키로는 읽지 않고, 트리거는 폐기한 키를 되살리는 UPDATE를 막습니다.
    const setState = (state) => db.query(
      'UPDATE pqc_vault.pqc_key_lifecycle SET state = $1 WHERE tenant_id = $2 AND key_id = $3 AND epoch = $4',
      [state, tenantId, binding.keyId, binding.epoch],
    );
    await setState('RETIRED');
    await assert.rejects(readValue(), /RETIRED/);
    await assert.rejects(setState('ACTIVE'), { code: '23514' });
  } finally {
    await db.end();
  }
}

main();
```

`pqc_recipient_keys.public_key`에는 ML-KEM 공개키의 원시 바이트를 넣고, 하이브리드 변형이면 X25519 공개키 32바이트를 뒤에 붙입니다. 두 값은 `publicKey.export({ format: 'raw-public' })`로 얻습니다. 읽을 때는 [3.4](#34-백업-암호화와-서명)의 `toPublicBundle(row.kem_variant, row.public_key)`로 되돌립니다. 서명된 항목의 `issuedAt`·`expiresAt`은 `signKeyDirectoryEntry`가 돌려준 값을 저장하고, 다시 확인할 때는 읽은 날짜에 `toISOString()`을 써서 같은 글자로 되돌립니다. 두 시각을 직접 정할 때는 `Date`로 주십시오.

## 4. 꼭 지킬 규칙

1. **`tenantId`, `epoch`, `keyId`는 셋 다 필수입니다.** 비어 있지 않은 문자열, 유한한 수, bigint만 받습니다. 다만 `unwrapTenantDek`는 빈 문자열도 받습니다. v0.31.0이 빈 문자열로 감싼 DEK를 열 수 있어야 하기 때문입니다. `encryptEnvelope`의 `table`, `rowId`, `column`, `keyVersion`에도 비어 있지 않은 값이 필요합니다. `1`과 `'1'`은 같은 값으로 봅니다. 객체로 된 UUID나 ObjectId는 `String(값)`으로 바꿔 넘기고, 값마다 다른 글자가 나오는지 확인하십시오. 빠진 값이 글자로 바뀐 `'undefined'`, `'null'`, `'NaN'`, `'[object Object]'`는 DEK를 감쌀 때 `tenantId`로 받지 않습니다. 다른 자리에 든 그런 글자는 알아채지 못합니다.
2. **감쌀 때는 `wrapTenantDekForDirectoryEntry`를 쓰십시오.** `verifyKeyDirectoryEntry`를 따로 부른다면 `tenantId`, `keyId`, 그리고 실제로 암호화에 쓸 `publicKey`를 넘기고, 확인한 그 객체로 감쌉니다. 거절 사유(`reason`)는 `missing_signature`, `expected_tenant_required`, `expected_key_id_required`, `public_key_required`, `tenant_mismatch`, `key_id_mismatch`, `variant_mismatch`, `fingerprint_mismatch`, `expired_entry`, `issued_in_future`, `invalid_signature` 가운데 하나입니다. 발급 시각이 미래인 항목은 시계 차이로 보고 5분까지만 받아들입니다.
3. **JWT에는 `aud`와 `exp`가 있어야 합니다.** 받는 서비스는 `audience`에 자기 이름을 적습니다. `signPqJwt`는 `claims`에 적은 `iat`과 `exp`를 항상 지금 시각과 `expiresInSeconds`로 바꿉니다. 모르는 옵션 이름은 오류입니다.
4. **백업은 서명을 먼저 확인하고 엽니다.** `openVerifiedBackupArtifact`를 쓰십시오. 서명이 틀리면 `PQC_INVALID_SIGNATURE`, 서명은 맞지만 `backupId`가 다르면 `PQC_BACKUP_ID_MISMATCH`를 던지고 열지 않습니다. 둘로 나누어 부른다면 `await kit.verifyBackupArtifact(...)`가 `true`일 때만 `unwrapBackupArtifact`를 부르십시오. 서명은 `wrapBackupArtifact`가 만든 칸을 모두 덮지만, 여러분이 묶음에 따로 붙인 칸은 덮지 않습니다. 서명이 맞아도 가장 새 백업이라는 뜻은 아니므로 `createdAt`을 기대한 값과 견주십시오.
5. **용도마다 서명 키를 나누십시오.** 디렉터리, 백업, JWT는 서로 다른 문맥(context)으로 서명하지만, 키 하나가 새면 그 키로 하는 일이 모두 무너집니다.
6. **시드는 `crypto.randomBytes()`로만 만드십시오.** `assertSeedEntropy`는 길이가 틀리거나, 모두 0이거나, 바이트 종류가 8가지보다 적거나, 짧은 바이트 묶음을 되풀이하거나, 1씩 커지거나 작아지는 시드를 거절합니다. 비밀번호나 시각에서 만든 시드는 통과시킵니다.
7. **캐시에서 받은 사본은 쓴 뒤 `fill(0)`으로 지우고, 끝낼 때 `dispose()`를 부르십시오.** 시간이 지난 키는 `set`, `get`, `size`를 쓸 때와 타이머가 지웁니다. 시간은 `performance.now()`로 재므로 시스템 시계를 되돌려도 키가 더 오래 남지 않습니다. `now`를 직접 넣으면 타이머가 없으므로 이 셋 중 하나를 불러야 지워집니다. DEK를 감싸는 함수와 `wrapBackupArtifact`는 부르는 순간의 값을 쓰므로, 부른 뒤에는 원본을 지우거나 그 버퍼를 다시 써도 됩니다. 이미 지워서 모두 0인 DEK는 `PQC_DEGENERATE_SECRET`으로 거절합니다.
8. **PostgreSQL 권한은 직접 정하십시오.** 앱 역할에는 `GRANT USAGE ON SCHEMA pqc_vault`, `GRANT SELECT, INSERT, UPDATE (state) ON pqc_vault.pqc_key_lifecycle`, `GRANT SELECT, INSERT, UPDATE ON pqc_vault.pqc_envelopes`, `GRANT SELECT ON pqc_vault.pqc_recipient_keys`만 줍니다. `pqc_recipient_keys`에 쓰는 권한은 키를 관리하는 역할에만 주십시오. 트리거는 `UPDATE`로 상태를 되돌리는 것만 막습니다. `pqc_key_lifecycle`의 `DELETE`나 `TRUNCATE` 권한이 있으면 폐기한 행을 지우고 다시 넣을 수 있고, 다른 열의 `UPDATE` 권한이 있으면 그 행의 `epoch`을 바꾼 뒤 같은 키를 `ACTIVE`로 새로 넣을 수 있습니다. 표의 소유자는 트리거를 끌 수 있으므로 표는 앱 역할이 아닌 역할로 만드십시오. 기본 `buildPg18PqcDdl()`은 행 단위 보안(RLS)을 만들지 않으며, `withRls: true` 옵션을 켜면 `FORCE ROW LEVEL SECURITY` 정책과 역할별 최소 권한(`pqc_key_lifecycle`는 `UPDATE (state)` 한정)이 함께 생성됩니다.
9. **키 상태는 앱이 지켜야 합니다.** 키트는 `state` 칸을 읽지 않으므로 `RETIRED`인 키도 넘기면 엽니다. 새 값은 `ACTIVE`인 키로만 암호화하고, 저장한 값은 `ACTIVE`나 `DECRYPT_ONLY`인 키로만 여십시오. `PENDING`은 아직 쓰지 않는 키이고, `RETIRED`는 더는 쓰지 않는 키입니다. `retire_after`가 지나도 상태가 저절로 바뀌지는 않습니다. `RETIRED`로 바꾸기 전에 그 키로 암호화한 값을 새 키로 옮기십시오.
10. **개인키는 한 번 만들어 저장하고, 되돌리기를 해 보십시오.** [3.3](#33-키-쌍을-한-번-만들어-저장하기)처럼 저장한 파일로 새 프로세스에서 백업 하나를 열어 본 뒤에야 그 백업을 믿을 수 있습니다.

## 5. 한계

- **Node.js 버전.** 키 쌍, 디렉터리, 테넌트 키 감싸기, HPKE, JWT, 백업을 암호화하고 여는 함수는 Node.js **24.15 이상**(OpenSSL 3.5 이상)이 필요합니다. 이 함수들이 쓰는 원시 키 형식이 [24.15.0에 들어왔습니다](https://nodejs.org/docs/latest-v24.x/api/crypto.html). 24.14.0에서는 `isNativePqcSupported()`가 `false`입니다. `signPqAsync`, `verifyPqAsync`, `signBackupArtifact`, `verifyBackupArtifact`는 24.8부터 됩니다. `encryptEnvelope`, `decryptEnvelope`, `ZeroizingDekCache`, 세션 토큰, 상태 확인, SQL 만들기는 22.16에서도 됩니다.
- **크기.** 단일 버퍼 함수(`wrapBackupArtifact`, `encryptEnvelope`, `signPqAsync` 등)는 한 번에 2,147,483,646바이트(2 GiB보다 2바이트 적음)까지 받고, 그보다 크면 `PQC_INPUT_TOO_LARGE`를 냅니다. 128 MiB 조각을 단일 버퍼로 처리하면 프로세스가 최대 약 1 GiB를 씁니다. 대용량 백업·WAL 스트림은 v0.33.0의 `sealBackupStream` / `openVerifiedBackupStream`과 `onFrame` / `onPlaintextChunk` 콜백을 써서 `O(chunkSize + log chunkCount)` 메모리로 처리하고 청크 누락·재정렬·잘림을 자동으로 차단하십시오. `onPlaintextChunk`는 각 청크를 검증한 직후(EOF·최종 머클 루트 확인 전) 호출되므로, 호출자는 임시 파일 등에 먼저 기록하고 `openVerifiedBackupStream`이 오류를 던지면 그 임시 출력을 폐기하십시오.
- **메모리에 남는 비밀.** `fill(0)`은 그 `Buffer`만 지웁니다. JavaScript 엔진이 만든 사본, `KeyObject` 안의 개인키, 디스크로 내려간 메모리는 지우지 못합니다. 컴퓨터가 절전 상태인 동안에는 캐시도 키를 지우지 못하고, 운영체제에 따라서는 깨어난 뒤에도 절전한 시간만큼 늦게 지울 수 있습니다.
- **막지 않는 것.** 개인키를 훔친 사람, 실행 중인 프로세스를 읽는 사람은 이 키트가 막지 못합니다. 예전 백업·키 상태의 롤백 탐지에는 `lib/pqc-transparency.cjs`의 `AntiRollbackLog`와 `verifyCheckpointExtension`을 외부 신뢰 증인(witness) 체크포인트와 함께 쓰십시오. 단일 저장소에 체크포인트와 로그를 함께 두면 저장소 전체 롤백은 탐지할 수 없습니다.

## 6. v0.31.0에서 옮기기

v0.31.0에서 값을 바르게 주고 만든 DEK, 백업, 디렉터리 항목은 그대로 열리고 확인됩니다.

| v0.31.0에서 쓰던 호출 | v0.32.0에서 일어나는 일 | 이렇게 쓰십시오 |
| --- | --- | --- |
| `wrapTenantDek(pub, dek, { tenant: 'acme', epoch, keyId })`처럼 이름이 틀리거나 빠짐 | 빠진 이름을 알리는 `PQC_INVALID_INPUT` | `{ tenantId: 'acme', epoch, keyId }`. 이미 저장한 DEK는 [아래 절차](#테넌트-없이-감싼-dek-옮기기)로 옮깁니다. |
| `epoch`에 `Date` 같은 객체 | `PQC_INVALID_INPUT` | 새로 감쌀 때는 `toISOString()` 문자열을 씁니다. 전에 `Date`로 감싼 DEK는 `String(그 Date)`를 주면 열리는데, 시간대와 **언어 설정**이 감쌀 때와 같아야 합니다. 이 글자는 `GMT+0900 (한국 표준시)`나 `GMT+0900 (Korean Standard Time)`처럼 그 컴퓨터의 언어로 적은 시간대 이름으로 끝나기 때문입니다. 열리지 않으면 감싼 컴퓨터의 언어로 적은 이름을 넣어 보십시오. |
| `tenantId`나 `epoch`에 빈 문자열이나 빈칸 | 감쌀 때 `PQC_INVALID_INPUT`. 여는 것은 됩니다. `keyId`의 빈칸은 v0.31.0도 거절했습니다. | 값이 빠진 곳을 찾아 고칩니다. 이미 그렇게 감싼 DEK는 [아래 절차](#테넌트-없이-감싼-dek-옮기기)로 옮깁니다. |
| `tenantId`에 글자 `'undefined'`, `'null'`, `'NaN'`, `'[object Object]'` | 감쌀 때 `PQC_INVALID_INPUT`. 여는 것은 됩니다. | 값이 빠진 곳을 찾아 고칩니다. 이미 그렇게 감싼 DEK는 [아래 절차](#테넌트-없이-감싼-dek-옮기기)로 옮깁니다. |
| `encryptEnvelope`의 `table`, `rowId`, `column`, `keyVersion`에 객체, `NaN`, `true` | `PQC_INVALID_INPUT`. 전에는 객체가 모두 `[object Object]`로 묶여, 값을 다른 행으로 옮겨도 열렸습니다. | `row`가 아니라 `row.id`를 넘깁니다. 이미 저장한 값은 `decryptEnvelope`에 전과 같은 값을 주면 열리니, 바른 값으로 다시 암호화합니다. |
| `fill(0)`으로 지운 DEK를 넘김 | `PQC_DEGENERATE_SECRET`. 전에는 모두 0인 키로 암호화했습니다. | 지우기 전에 넘깁니다. 이미 그렇게 암호화한 값은 누구나 열 수 있으니, `decryptEnvelope`로 열어 새 DEK로 다시 암호화합니다. |
| `JSON.stringify(privateBundle)` | `PQC_KEY_NOT_SERIALIZABLE`. 전에는 키가 빠진 채 저장되었습니다. | [3.3](#33-키-쌍을-한-번-만들어-저장하기)처럼 저장합니다. 전에 그렇게 저장한 파일에는 키가 없습니다. 다만 키를 PEM으로 바꾸는 함수를 둘째 인자로 주었다면 그 파일에는 키가 들어 있으니 버리지 말고, 호출만 `JSON.stringify({ ...privateBundle }, 함수)`로 고칩니다. |
| 바뀌거나 잘린 암호문을 열 때 | `PQC_AUTHENTICATION_FAILED`. 전에는 `code`가 없는 오류였습니다. | 오류를 메시지로 구별하던 코드는 `code`를 보게 고칩니다. |
| `verifyKeyDirectoryEntry(key, entry, { tenantId, keyId })` | `reason: 'public_key_required'` | `publicKey`에 암호화에 쓸 키나 공개키 묶음을 넣거나 `wrapTenantDekForDirectoryEntry`를 씁니다. |
| `verifyKeyDirectoryEntry(key, entry)` | `reason: 'expected_tenant_required'` 또는 `'expected_key_id_required'` | 기대하는 `tenantId`와 `keyId`를 넣습니다. |
| 발급 시각이 5분 넘게 미래인 항목 | `reason: 'issued_in_future'` | 서명하는 서버의 시계를 맞춥니다. |
| `signPqJwt({ sub })` | `PQC_AUDIENCE_REQUIRED` | `aud`를 넣거나 `audience` 옵션을 줍니다. |
| `verifyPqJwt(token, key, { algorithms })` | `PQC_AUDIENCE_REQUIRED` | `audience: '이 서비스의 이름'`을 줍니다. |
| `exp`가 없는 토큰, `aud`가 없거나 다른 토큰 | `PQC_INVALID_JWT`, `PQC_AUDIENCE_MISMATCH` | 발급하는 쪽을 먼저 고칩니다. 옛 토큰이 모두 만료된 뒤에 확인하는 쪽을 올립니다. **한 앱이 발급도 하고 확인도 한다면** v0.31.0을 쓰는 동안 `claims`에 `aud`를 먼저 넣고, `aud`가 없는 토큰이 모두 만료된 뒤에 키트를 바꿉니다. |
| JWT 함수에 없는 옵션 이름, `crit` 머리글이 있는 토큰 | `PQC_INVALID_INPUT`, `PQC_INVALID_JWT` | 옵션 이름을 고칩니다. 키트는 `crit` 확장을 지원하지 않습니다. |
| 만료 시각에 `maxClockSkewSeconds`(기본 30초)를 더한 바로 그 초에 확인 | `PQC_TOKEN_EXPIRED`. 전에는 1초 더 받아들였습니다. | 바꿀 것이 없습니다. |
| 서명 없이 `wrapBackupArtifact`만 사용 | `unwrapBackupArtifact`로 전처럼 열립니다. | 새 백업은 `signBackupArtifact`로 서명하고 `openVerifiedBackupArtifact`로 엽니다. |
| `createdAt: new Date()`로 만든 백업 | 이제 ISO 문자열로 저장합니다. | v0.31.0이 만들고 JSON에 저장해 열리지 않던 묶음은 `bundle.createdAt = bundle.payload.keyVersion`으로 바꾸면 열립니다. |
| 2 GiB에 가까운 자료 | `PQC_INPUT_TOO_LARGE`. `verifyPqAsync`도 `false` 대신 이 오류를 냅니다. | 파일을 나눕니다. |
| `importSeededKeyPair`에 1씩 커지는 시드나 같은 묶음을 되풀이한 시드 | `PQC_DEGENERATE_SEED` | `crypto.randomBytes()`로 새 키를 만듭니다. |
| `buildPg18PqcDdl()`을 v0.31.0 표가 있는 스키마에 실행 | 없는 열 오류가 납니다. 한 트랜잭션으로 실행했다면 아무것도 바뀌지 않습니다. | 다른 `schema`나 `tablePrefix`로 새 표를 만들고 자료를 옮깁니다. |
| `ZeroizingDekCache` | 호출 방법은 같습니다. 시간이 지난 키를 스스로 지우고, 시간을 `Date.now()`가 아니라 `performance.now()`로 잽니다. | 끝낼 때 `dispose()`를 부릅니다. 시험에서 시계를 바꾸려면 `now` 옵션을 씁니다. |

### 테넌트 없이 감싼 DEK 옮기기

`tenantId` 이름이 틀렸거나 빠진 채 v0.31.0으로 감싼 DEK에는 테넌트 자리에 글자 `'undefined'`가 묶여 있습니다. 그래서 틀린 이름으로도 바른 이름으로도 열리지 않지만, `tenantId: 'undefined'`를 주면 열립니다. 이렇게 열어 바른 테넌트로 다시 감쌉니다.

1. 감싼 DEK가 든 표를 백업합니다.
2. DEK마다 아래 `moveDek`을 실행합니다. 어느 테넌트의 DEK인지는 봉투에 적혀 있지 않으므로 여러분의 기록에서 가져옵니다.
3. 새 봉투를 옛 봉투 옆에 저장합니다. 저장한 새 봉투를 다시 읽어 열고, 그 DEK로 그 테넌트의 자료가 실제로 풀리는지 확인합니다.
4. 모든 DEK에서 3번이 끝난 뒤에만 옛 봉투를 지웁니다.

```js
// move-dek.cjs: DEK마다 moveDek(recipient, oldWrapped, { tenantId: 'acme', epoch: 1, keyId: 'kek-1' })을 부릅니다
const kit = require('./pqc-kit.cjs');

// recipient: { publicBundle, privateBundle }. binding: 이번에 묶을 바른 값입니다.
// was: 옛 봉투에 실제로 묶인 값입니다. tenantId만 빠졌던 DEK에는 적지 않아도 됩니다.
async function moveDek(recipient, oldWrapped, binding, was = { ...binding, tenantId: 'undefined' }) {
  const dek = kit.unwrapTenantDek(recipient.privateBundle, oldWrapped, was);
  let check;
  try {
    const wrapped = await kit.wrapTenantDek(recipient.publicBundle, dek, binding);
    check = kit.unwrapTenantDek(recipient.privateBundle, wrapped, binding);
    if (!check.equals(dek)) throw new Error('다시 감싼 DEK가 다릅니다. 옛 봉투를 지우지 마십시오.');
    return wrapped;
  } finally {
    dek.fill(0);
    if (check) check.fill(0);
  }
}

module.exports = { moveDek };
```

`epoch`이나 `keyId`도 빠졌던 DEK에는 `was`에 그 자리도 `'undefined'`로 적습니다. 값이 `null`, `NaN`, 객체였다면 묶인 글자는 `'null'`, `'NaN'`, `'[object Object]'`입니다. 빈 문자열이나 빈칸이었다면 그대로 `''`, `' '`를 적습니다. 빈 배열은 `''`로 묶였습니다.
