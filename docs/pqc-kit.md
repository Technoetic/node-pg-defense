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
- **키를 KMS나 HSM에 둘 수 있습니다.** 그쪽을 쓰십시오. 이 키트는 개인키를 프로세스 메모리에서 다루며 키 보관, 접근 기록, 교체 일정은 맡지 않습니다.
- **다른 프로그램과 암호문을 주고받아야 합니다.** 하이브리드 KEM, 봉투, 디렉터리 항목, 백업 형식은 이 프로젝트가 정한 것이라 다른 도구가 읽지 못합니다. 변형 이름 `X25519MLKEM768`은 TLS 그룹 이름과 같지만 키를 섞는 방법이 다릅니다. HPKE 함수는 RFC 9180과 `draft-ietf-hpke-pq`, JWT 함수는 RFC 9964 형식을 따릅니다.
- **큰 파일을 흘려 보내며 암호화해야 합니다.** 이 키트는 자료 전체를 메모리에 올립니다([§5](#5-한계)).
- **인증받은 암호 모듈이 필요합니다.** 이 키트는 FIPS 140 인증 모듈이 아닙니다.

## 2. 함수 목록

| 하는 일 | 함수 | 설명 |
| --- | --- | --- |
| 실행 환경 확인 | `isNativePqcSupported`, `requirePqSignatureApi` | 앞의 것은 KEM까지 쓸 수 있는지 `true`/`false`로 답합니다. 뒤의 것은 서명 API가 없으면 오류를 냅니다. |
| 받는 쪽 키 | `generateHybridKemKeyPair`, `importSeededKeyPair`, `verifyKeyPairConsistency` | X25519와 ML-KEM 키 쌍을 만들고, 시드에서 키를 만들고, 개인키와 공개키가 한 쌍인지 봅니다. |
| 키 지문 | `keyFingerprintSha256` | 공개키 하나 또는 공개키 묶음에서 지문을 직접 계산합니다. 묶음에 적힌 지문은 읽지 않습니다. |
| 시드 검사 | `assertSeedEntropy` | 눈에 띄게 망가진 시드만 걸러 냅니다. 이름과 달리 엔트로피를 재지 않습니다. |
| 공유 비밀 만들기 | `hybridEncapsulate`, `hybridDecapsulate`, `assertValidX25519Point` | 아래 함수들이 쓰는 부품입니다. 보통은 직접 부르지 않습니다. |
| 키 디렉터리 | `signKeyDirectoryEntry`, `verifyKeyDirectoryEntry` | "이 공개키는 이 테넌트의 이 키"라는 항목에 서명하고 확인합니다. |
| 테넌트 키 감싸기 | `wrapTenantDekForDirectoryEntry`, `wrapTenantDek`, `unwrapTenantDek` | 데이터 암호화 키(DEK) 32바이트를 받는 쪽 공개키로 감싸고 엽니다. 첫 번째 함수는 디렉터리 확인과 감싸기를 한 번에 합니다. |
| 값 암호화 | `encryptEnvelope`, `decryptEnvelope`, `ctxCommitTag` | DEK로 값을 암호화하고 표·행·열·키 버전에 묶습니다. 마지막 함수는 앞의 둘이 쓰는 확인 태그입니다. |
| 메시지 한 건 암호화 | `hpkeSeal`, `hpkeOpen` | ML-KEM을 쓰는 HPKE 기본 모드입니다. 보낸 사람은 확인하지 않습니다. |
| 서명 | `signPqAsync`, `verifyPqAsync` | ML-DSA·SLH-DSA 서명입니다. 난수를 섞는 방식만 쓰고, 서명한 뒤 스스로 확인합니다. |
| JWT | `signPqJwt`, `verifyPqJwt`, `exportAkpJwk` | ML-DSA JWT를 만들고 확인하며, 공개키를 JWK로 내보냅니다. |
| 세션 쿠키 | `generateOpaqueSessionToken`, `hashOpaqueSessionToken`, `verifyOpaqueSessionToken` | ML-DSA 토큰은 쿠키 한도(4,096바이트)를 넘을 수 있어, 쿠키에는 짧은 난수 토큰을 둡니다. |
| 백업 | `wrapBackupArtifact`, `signBackupArtifact`, `verifyBackupArtifact`, `unwrapBackupArtifact` | 암호화, 서명, 서명 확인, 열기 순서로 씁니다. |
| 키 캐시 | `ZeroizingDekCache` | DEK를 정한 시간만 메모리에 두고, 내보낼 때 0으로 덮어씁니다. |
| PostgreSQL | `buildPg18PqcDdl`, `canTransitionKeyState` | 위 결과를 담을 표와 키 상태 트리거의 SQL을 만들고, 허용된 상태 변경인지 답합니다. |
| 상수 | `HYBRID_VARIANTS`, `HPKE_KEMS`, `HPKE_AEADS`, `PQ_JWT_ALGS`, `KEY_LIFECYCLE_STATES` | 지원하는 이름과 크기입니다. |

오류에는 모두 `PQC_`로 시작하는 `code`가 있습니다. 확인에 실패했을 때 `verifyPqAsync`와 `verifyBackupArtifact`는 `false`를, `verifyKeyDirectoryEntry`는 `{ ok: false, reason }`을 돌려주고, 나머지는 오류를 던집니다. **돌려받은 값을 꼭 확인하십시오.**

## 3. 사용 예

`lib/pqc-kit.cjs`를 같은 폴더에 `pqc-kit.cjs`로 복사한 상태를 기준으로 합니다. 이 문서의 코드 블록은 저장소 시험(`test/pqc-kit-v032.test.cjs`)이 문서에서 꺼내 그대로 실행합니다. 시험에서는 PostgreSQL 드라이버와 옛 키트 자리에 그 동작을 흉내 내는 짧은 코드를 넣습니다.

### 3.1 테넌트 키 감싸기 (디렉터리 확인 포함)

```js
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const kit = require('./pqc-kit.cjs');

async function main() {
  // 받는 쪽: 키 쌍을 만듭니다. privateBundle은 밖으로 내보내지 않습니다.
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

### 3.3 백업: 암호화와 서명

암호화는 내용을 숨길 뿐 누가 만들었는지는 알려 주지 않습니다. 공개키를 가진 사람은 누구나 열리는 백업을 만들 수 있으므로 **백업에는 암호화와 서명이 둘 다 필요합니다.** 되돌릴 때는 **서명을 먼저 확인하고, 맞을 때만 엽니다.**

```js
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const kit = require('./pqc-kit.cjs');

async function main() {
  const restore = await kit.generateHybridKemKeyPair('X25519MLKEM1024'); // 개인키는 복원하는 쪽에만 둡니다
  const signer = crypto.generateKeyPairSync('ml-dsa-65'); // 서명 개인키는 백업 저장소에 두지 않습니다
  const wal = Buffer.from('WAL 조각의 바이트');

  // 만들기: 암호화한 묶음 전체에 서명합니다.
  const bundle = await kit.wrapBackupArtifact(restore.publicBundle, wal, {
    backupId: 'orders-2026-12-26-part-001',
    walStartLsn: '0/3000060',
  });
  const signature = await kit.signBackupArtifact(signer.privateKey, bundle);
  const stored = JSON.stringify({ bundle, signature: signature.toString('base64') });

  // 되돌리기: JSON에서 읽은 Buffer를 되살리고, 서명을 확인한 뒤에 엽니다.
  const reviveBuffers = (key, value) => (value && value.type === 'Buffer' ? Buffer.from(value.data) : value);
  const loaded = JSON.parse(stored, reviveBuffers);
  const trusted = await kit.verifyBackupArtifact(signer.publicKey, loaded.bundle, Buffer.from(loaded.signature, 'base64'));
  if (!trusted) throw new Error('서명이 맞지 않는 백업이라 열지 않습니다.');
  assert.equal(loaded.bundle.backupId, 'orders-2026-12-26-part-001'); // 찾던 백업인지도 확인합니다
  assert.ok(kit.unwrapBackupArtifact(restore.privateBundle, loaded.bundle).equals(wal));

  // 공개키만으로 만든 가짜 백업은 열리지만, 서명 확인을 통과하지 못합니다.
  const forged = await kit.wrapBackupArtifact(restore.publicBundle, '가짜', { backupId: bundle.backupId });
  assert.equal(kit.unwrapBackupArtifact(restore.privateBundle, forged).toString('utf8'), '가짜');
  assert.equal(await kit.verifyBackupArtifact(signer.publicKey, forged, signature), false);
}

main();
```

JSON은 `Buffer`를 숫자 배열로 적어 원래 크기의 약 3.6배가 됩니다. 큰 백업은 `bundle.payload.ciphertext`를 파일로 따로 저장하고 나머지만 JSON에 두십시오.

### 3.4 DEK 캐시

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

### 3.5 PostgreSQL에 저장하고 읽기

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

    // 저장: 그 DEK로 암호화한 값
    const cell = { table: 'customers', rowId: '42', column: 'tax_id' };
    const sealed = kit.encryptEnvelope({ dek, plaintext: '예시 값', ...cell, keyVersion: 'kek-1/1' });
    await db.query(
      `INSERT INTO pqc_vault.pqc_envelopes
         (id, tenant_id, key_id, epoch, table_name, row_id, column_name, key_version,
          envelope_version, alg, iv, ciphertext, auth_tag, commit_tag)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`,
      [
        crypto.randomUUID(), binding.tenantId, binding.keyId, binding.epoch, cell.table, cell.rowId, cell.column,
        sealed.keyVersion, sealed.version, sealed.alg, sealed.iv, sealed.ciphertext, sealed.authTag, sealed.commitTag,
      ],
    );

    // 읽기: 테넌트, 표, 행, 열은 요청에서 이미 아는 값을 씁니다. 행에 적힌 값은 믿지 않습니다.
    const tenantId = 'acme';
    const { rows: [value] } = await db.query(
      `SELECT * FROM pqc_vault.pqc_envelopes
       WHERE tenant_id = $1 AND table_name = $2 AND row_id = $3 AND column_name = $4`,
      [tenantId, cell.table, cell.rowId, cell.column],
    );
    const { rows: [key] } = await db.query(
      'SELECT * FROM pqc_vault.pqc_key_lifecycle WHERE tenant_id = $1 AND key_id = $2 AND epoch = $3',
      [tenantId, value.key_id, value.epoch],
    );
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
    const plain = kit.decryptEnvelope({
      dek: opened,
      envelope: {
        version: value.envelope_version, alg: value.alg, keyVersion: value.key_version,
        iv: value.iv, ciphertext: value.ciphertext, authTag: value.auth_tag, commitTag: value.commit_tag,
      },
      ...cell,
      keyVersion: value.key_version,
    });
    assert.equal(plain.toString('utf8'), '예시 값');

    // 키 상태: 한 번 폐기한 키는 트리거가 되살리지 못하게 막습니다.
    const setState = (state) => db.query(
      'UPDATE pqc_vault.pqc_key_lifecycle SET state = $1 WHERE tenant_id = $2 AND key_id = $3 AND epoch = $4',
      [state, tenantId, binding.keyId, binding.epoch],
    );
    await setState('RETIRED');
    await assert.rejects(setState('ACTIVE'), { code: '23514' });
  } finally {
    await db.end();
  }
}

main();
```

`pqc_recipient_keys.public_key`에는 ML-KEM 공개키의 원시 바이트를 넣고, 하이브리드 변형이면 X25519 공개키 32바이트를 뒤에 붙입니다. 두 값은 `publicKey.export({ format: 'raw-public' })`로 얻습니다. 서명된 항목의 `issuedAt`·`expiresAt`은 `signKeyDirectoryEntry`가 돌려준 값을 저장하고, 다시 확인할 때는 읽은 날짜에 `toISOString()`을 써서 같은 글자로 되돌립니다. 두 시각을 직접 정할 때는 `Date`로 주십시오.

## 4. 꼭 지킬 규칙

1. **`tenantId`, `epoch`, `keyId`는 셋 다 필수입니다.** 비어 있지 않은 문자열, 유한한 수, bigint만 받습니다. `1`과 `'1'`은 같은 값으로 봅니다.
2. **감쌀 때는 `wrapTenantDekForDirectoryEntry`를 쓰십시오.** `verifyKeyDirectoryEntry`를 따로 부른다면 `tenantId`, `keyId`, 그리고 실제로 암호화에 쓸 `publicKey`를 넘기고, 확인한 그 객체로 감쌉니다. 거절 사유(`reason`)는 `missing_signature`, `expected_tenant_required`, `expected_key_id_required`, `public_key_required`, `tenant_mismatch`, `key_id_mismatch`, `variant_mismatch`, `fingerprint_mismatch`, `expired_entry`, `issued_in_future`, `invalid_signature` 가운데 하나입니다. 발급 시각이 미래인 항목은 시계 차이로 보고 5분까지만 받아들입니다.
3. **JWT에는 `aud`와 `exp`가 있어야 합니다.** 받는 서비스는 `audience`에 자기 이름을 적습니다. `signPqJwt`는 `claims`에 적은 `iat`과 `exp`를 항상 지금 시각과 `expiresInSeconds`로 바꿉니다. 모르는 옵션 이름은 오류입니다.
4. **백업은 서명을 먼저 확인하고 엽니다.** `verifyBackupArtifact`가 `true`일 때만 `unwrapBackupArtifact`를 부르십시오. 서명은 `wrapBackupArtifact`가 만든 칸을 모두 덮지만, 여러분이 묶음에 따로 붙인 칸은 덮지 않습니다. 서명이 맞아도 가장 새 백업이라는 뜻은 아니므로 `backupId`와 `createdAt`을 기대한 값과 견주십시오.
5. **용도마다 서명 키를 나누십시오.** 디렉터리, 백업, JWT는 서로 다른 문맥(context)으로 서명하지만, 키 하나가 새면 그 키로 하는 일이 모두 무너집니다.
6. **시드는 `crypto.randomBytes()`로만 만드십시오.** `assertSeedEntropy`는 길이가 틀리거나, 모두 0이거나, 바이트 종류가 8가지보다 적거나, 짧은 바이트 묶음을 되풀이하거나, 1씩 커지거나 작아지는 시드를 거절합니다. 비밀번호나 시각에서 만든 시드는 통과시킵니다.
7. **캐시에서 받은 사본은 쓴 뒤 `fill(0)`으로 지우고, 끝낼 때 `dispose()`를 부르십시오.** 시간이 지난 키는 `set`, `get`, `size`를 쓸 때와 타이머가 지웁니다. `now`를 직접 넣으면 타이머가 없으므로 이 셋 중 하나를 불러야 지워집니다.
8. **PostgreSQL 권한은 직접 정하십시오.** 트리거는 `UPDATE`로 상태를 바꾸는 것만 막습니다. 행을 지우고 다시 넣는 것은 막지 못하므로 앱 역할에 `pqc_key_lifecycle`의 `DELETE` 권한을 주지 마십시오. 행 단위 보안(RLS)은 만들어 주지 않습니다.

## 5. 한계

- **Node.js 버전.** 키 쌍, 디렉터리, 테넌트 키 감싸기, HPKE, JWT, 백업 암호화는 Node.js **24.15 이상**(OpenSSL 3.5 이상)이 필요합니다. 이 함수들이 쓰는 원시 키 형식이 [24.15.0에 들어왔습니다](https://nodejs.org/docs/latest-v24.x/api/crypto.html). 24.14.0에서는 `isNativePqcSupported()`가 `false`입니다. `signPqAsync`, `verifyPqAsync`, `signBackupArtifact`, `verifyBackupArtifact`는 24.8부터 됩니다. `encryptEnvelope`, `decryptEnvelope`, `ZeroizingDekCache`, 세션 토큰, 상태 확인, SQL 만들기는 22.16에서도 됩니다.
- **크기.** 한 번에 2,147,483,646바이트(2 GiB보다 2바이트 적음)까지 받고, 그보다 크면 `PQC_INPUT_TOO_LARGE`를 냅니다. 스트리밍은 없고 원문의 몇 배나 되는 메모리를 씁니다. 128 MiB 조각을 암호화하고 서명하고 확인한 시험에서 프로세스가 최대 약 1 GiB를 썼습니다. 큰 파일은 이 정도 크기의 조각으로 나누고 조각마다 `backupId`를 다르게 주십시오. 조각이 빠지거나 순서가 바뀐 것은 키트가 알지 못하므로 조각 수와 순서를 `backupId`에 적어 확인하십시오.
- **메모리에 남는 비밀.** `fill(0)`은 그 `Buffer`만 지웁니다. JavaScript 엔진이 만든 사본, `KeyObject` 안의 개인키, 디스크로 내려간 메모리는 지우지 못합니다.
- **막지 않는 것.** 개인키를 훔친 사람, 실행 중인 프로세스를 읽는 사람, 예전 백업이나 예전 행을 그대로 되돌려 놓는 사람은 이 키트가 막지 못합니다.

## 6. v0.31.0에서 옮기기

v0.31.0에서 값을 바르게 주고 만든 DEK, 백업, 디렉터리 항목은 그대로 열리고 확인됩니다.

| v0.31.0에서 쓰던 호출 | v0.32.0에서 일어나는 일 | 이렇게 쓰십시오 |
| --- | --- | --- |
| `wrapTenantDek(pub, dek, { tenant: 'acme', epoch, keyId })`처럼 이름이 틀리거나 빠짐 | 빠진 이름을 알리는 `PQC_INVALID_INPUT` | `{ tenantId: 'acme', epoch, keyId }`. 이미 저장한 DEK는 [아래 절차](#테넌트-없이-감싼-dek-옮기기)로 옮깁니다. |
| `epoch`에 `Date` 같은 객체 | `PQC_INVALID_INPUT` | 새로 감쌀 때는 `toISOString()` 문자열을 씁니다. 전에 `Date`로 감싼 DEK는 같은 시간대에서 `String(그 Date)`를 주면 열립니다. |
| `verifyKeyDirectoryEntry(key, entry, { tenantId, keyId })` | `reason: 'public_key_required'` | `publicKey`에 암호화에 쓸 키나 공개키 묶음을 넣거나 `wrapTenantDekForDirectoryEntry`를 씁니다. |
| `verifyKeyDirectoryEntry(key, entry)` | `reason: 'expected_tenant_required'` 또는 `'expected_key_id_required'` | 기대하는 `tenantId`와 `keyId`를 넣습니다. |
| 발급 시각이 5분 넘게 미래인 항목 | `reason: 'issued_in_future'` | 서명하는 서버의 시계를 맞춥니다. |
| `signPqJwt({ sub })` | `PQC_AUDIENCE_REQUIRED` | `aud`를 넣거나 `audience` 옵션을 줍니다. |
| `verifyPqJwt(token, key, { algorithms })` | `PQC_AUDIENCE_REQUIRED` | `audience: '이 서비스의 이름'`을 줍니다. |
| `exp`가 없는 토큰, `aud`가 없거나 다른 토큰 | `PQC_INVALID_JWT`, `PQC_AUDIENCE_MISMATCH` | 발급하는 쪽을 먼저 고칩니다. 옛 토큰이 모두 만료된 뒤에 확인하는 쪽을 올립니다. |
| JWT 함수에 없는 옵션 이름, `crit` 머리글이 있는 토큰 | `PQC_INVALID_INPUT`, `PQC_INVALID_JWT` | 옵션 이름을 고칩니다. 키트는 `crit` 확장을 지원하지 않습니다. |
| 만료 시각에 `maxClockSkewSeconds`(기본 30초)를 더한 바로 그 초에 확인 | `PQC_TOKEN_EXPIRED`. 전에는 1초 더 받아들였습니다. | 바꿀 것이 없습니다. |
| 서명 없이 `wrapBackupArtifact`만 사용 | 전처럼 열립니다. | `signBackupArtifact`와 `verifyBackupArtifact`를 더합니다. |
| `createdAt: new Date()`로 만든 백업 | 이제 ISO 문자열로 저장합니다. | v0.31.0이 만들고 JSON에 저장해 열리지 않던 묶음은 `bundle.createdAt = bundle.payload.keyVersion`으로 바꾸면 열립니다. |
| 2 GiB에 가까운 자료 | `PQC_INPUT_TOO_LARGE`. `verifyPqAsync`도 `false` 대신 이 오류를 냅니다. | 파일을 나눕니다. |
| `importSeededKeyPair`에 1씩 커지는 시드나 같은 묶음을 되풀이한 시드 | `PQC_DEGENERATE_SEED` | `crypto.randomBytes()`로 새 키를 만듭니다. |
| `buildPg18PqcDdl()`을 v0.31.0 표가 있는 스키마에 실행 | 없는 열 오류가 납니다. 한 트랜잭션으로 실행했다면 아무것도 바뀌지 않습니다. | 다른 `schema`나 `tablePrefix`로 새 표를 만들고 자료를 옮깁니다. |
| `ZeroizingDekCache` | 호출 방법은 같습니다. 시간이 지난 키를 스스로 지웁니다. | 끝낼 때 `dispose()`를 부릅니다. |

### 테넌트 없이 감싼 DEK 옮기기

`tenantId` 이름이 틀렸거나 빠진 채 v0.31.0으로 감싼 DEK는 새 함수로 열 수 없습니다. 옛 함수로 열어 테넌트를 넣고 다시 감쌉니다.

1. 감싼 DEK가 든 표를 백업합니다.
2. v0.31.0 키트를 준비합니다. `git clone --depth 1 --branch v0.31.0 https://github.com/Technoetic/node-pg-defense.git npd-v0.31.0`을 실행하고, 그 안의 `lib/pqc-kit.cjs`를 `pqc-kit-v0.31.0.cjs`라는 이름으로 복사합니다.
3. DEK마다 아래 `moveDek`을 실행합니다. 어느 테넌트의 DEK인지는 봉투에 적혀 있지 않으므로 여러분의 기록에서 가져옵니다.
4. 새 봉투를 옛 봉투 옆에 저장합니다. 저장한 새 봉투를 다시 읽어 열고, 그 DEK로 그 테넌트의 자료가 실제로 풀리는지 확인합니다.
5. 모든 DEK에서 4번이 끝난 뒤에만 옛 봉투를 지웁니다.

```js
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const kit = require('./pqc-kit.cjs');
const oldKit = require('./pqc-kit-v0.31.0.cjs');

// oldOptions: v0.31.0에서 감쌀 때 쓴 옵션 그대로입니다. binding: 이번에 묶을 바른 값입니다.
async function moveDek(recipient, oldWrapped, oldOptions, binding) {
  const dek = oldKit.unwrapTenantDek(recipient.privateBundle, oldWrapped, oldOptions);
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

async function main() {
  // 옛 자료를 흉내 냅니다. tenantId를 tenant로 잘못 적어 테넌트가 묶이지 않았습니다.
  const recipient = await kit.generateHybridKemKeyPair();
  const dek = crypto.randomBytes(32);
  const oldOptions = { tenant: 'acme', epoch: 1, keyId: 'kek-1' };
  const oldWrapped = await oldKit.wrapTenantDek(recipient.publicBundle, dek, oldOptions);

  // 새 함수로는 틀린 이름으로도, 바른 이름으로도 열리지 않습니다.
  const binding = { tenantId: 'acme', epoch: 1, keyId: 'kek-1' };
  assert.throws(() => kit.unwrapTenantDek(recipient.privateBundle, oldWrapped, oldOptions), { code: 'PQC_INVALID_INPUT' });
  assert.throws(() => kit.unwrapTenantDek(recipient.privateBundle, oldWrapped, binding), { code: 'PQC_COMMITMENT_MISMATCH' });

  const moved = await moveDek(recipient, oldWrapped, oldOptions, binding);
  assert.ok(kit.unwrapTenantDek(recipient.privateBundle, moved, binding).equals(dek));
}

main();
```
