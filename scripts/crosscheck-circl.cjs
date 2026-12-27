#!/usr/bin/env node
'use strict';

// CI helper: non-OpenSSL cross-library PQC interoperability check between Node.js 24 native
// node:crypto (OpenSSL 3.5+) and cloudflare/circl (independent pure-Go FIPS 203/204 implementation).
// Uses only bundled public NIST ACVP examples and fresh ephemeral test keys; zero runtime deps.

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { importExpandedMlKemPrivateKey } = require('../lib/mlkem-kat.cjs');
const mldsaPrompt = require('../test/fixtures/mldsa-acvp/prompt.json');
const mldsaExpected = require('../test/fixtures/mldsa-acvp/expectedResults.json');
const mlkemPrompt = require('../test/fixtures/mlkem-acvp/prompt.json');
const mlkemExpected = require('../test/fixtures/mlkem-acvp/expectedResults.json');

const GO_HARNESS = `package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"

	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

type Input struct {
	MldsaAcvp []struct {
		TcId     int    \`json:"tcId"\`
		PkHex    string \`json:"pkHex"\`
		MsgHex   string \`json:"msgHex"\`
		CtxHex   string \`json:"ctxHex"\`
		SigHex   string \`json:"sigHex"\`
		Expected bool   \`json:"expected"\`
	} \`json:"mldsaAcvp"\`
	MlkemAcvp []struct {
		TcId     int    \`json:"tcId"\`
		DkHex    string \`json:"dkHex"\`
		CtHex    string \`json:"ctHex"\`
		Expected string \`json:"expected"\`
	} \`json:"mlkemAcvp"\`
	NodeMldsa struct {
		PkHex  string \`json:"pkHex"\`
		MsgHex string \`json:"msgHex"\`
		CtxHex string \`json:"ctxHex"\`
		SigHex string \`json:"sigHex"\`
	} \`json:"nodeMldsa"\`
	NodeMlkemPkHex string \`json:"nodeMlkemPkHex"\`
	SignMsgHex     string \`json:"signMsgHex"\`
	SignCtxHex     string \`json:"signCtxHex"\`
}

type Output struct {
	MldsaAcvpChecked   int    \`json:"mldsaAcvpChecked"\`
	MlkemAcvpChecked   int    \`json:"mlkemAcvpChecked"\`
	NodeMldsaValid     bool   \`json:"nodeMldsaValid"\`
	NodeMldsaTampered  bool   \`json:"nodeMldsaTampered"\`
	CirclMldsaPkHex    string \`json:"circlMldsaPkHex"\`
	CirclMldsaSigHex   string \`json:"circlMldsaSigHex"\`
	EncapCtHex         string \`json:"encapCtHex"\`
	EncapSsHex         string \`json:"encapSsHex"\`
	CirclMlkemPkHex    string \`json:"circlMlkemPkHex"\`
	CirclMlkemDkHex    string \`json:"circlMlkemDkHex"\`
}

type DecapInput struct {
	DkHex string \`json:"dkHex"\`
	CtHex string \`json:"ctHex"\`
}

type DecapOutput struct {
	SsHex string \`json:"ssHex"\`
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "expected mode: round1|decap")
		os.Exit(2)
	}
	if os.Args[1] == "decap" {
		var in DecapInput
		if err := json.NewDecoder(os.Stdin).Decode(&in); err != nil {
			panic(err)
		}
		sch := mlkem768.Scheme()
		sk, err := sch.UnmarshalBinaryPrivateKey(mustHex(in.DkHex))
		if err != nil {
			panic(err)
		}
		ss, err := sch.Decapsulate(sk, mustHex(in.CtHex))
		if err != nil {
			panic(err)
		}
		_ = json.NewEncoder(os.Stdout).Encode(DecapOutput{SsHex: hex.EncodeToString(ss)})
		return
	}

	var in Input
	if err := json.NewDecoder(os.Stdin).Decode(&in); err != nil {
		panic(err)
	}
	var out Output

	// 1. Verify bundled NIST ACVP ML-DSA-65 vectors with CIRCL.
	for _, tc := range in.MldsaAcvp {
		var pk mldsa65.PublicKey
		if err := pk.UnmarshalBinary(mustHex(tc.PkHex)); err != nil {
			panic(err)
		}
		ok := mldsa65.Verify(&pk, mustHex(tc.MsgHex), mustHex(tc.CtxHex), mustHex(tc.SigHex))
		if ok != tc.Expected {
			fmt.Fprintf(os.Stderr, "ML-DSA-65 ACVP tcId %d mismatch: got %v want %v\\n", tc.TcId, ok, tc.Expected)
			os.Exit(1)
		}
		out.MldsaAcvpChecked++
	}

	// 2. Decapsulate bundled NIST ACVP ML-KEM-768 vectors with CIRCL.
	sch := mlkem768.Scheme()
	for _, tc := range in.MlkemAcvp {
		sk, err := sch.UnmarshalBinaryPrivateKey(mustHex(tc.DkHex))
		if err != nil {
			panic(err)
		}
		ss, err := sch.Decapsulate(sk, mustHex(tc.CtHex))
		if err != nil {
			panic(err)
		}
		got := hex.EncodeToString(ss)
		if got != tc.Expected {
			fmt.Fprintf(os.Stderr, "ML-KEM-768 ACVP tcId %d mismatch\\n", tc.TcId)
			os.Exit(1)
		}
		out.MlkemAcvpChecked++
	}

	// 3. Verify Node.js 24 ML-DSA-65 signature (valid + 1-bit tampered negative control).
	var nodePk mldsa65.PublicKey
	if err := nodePk.UnmarshalBinary(mustHex(in.NodeMldsa.PkHex)); err != nil {
		panic(err)
	}
	nodeMsg := mustHex(in.NodeMldsa.MsgHex)
	nodeCtx := mustHex(in.NodeMldsa.CtxHex)
	nodeSig := mustHex(in.NodeMldsa.SigHex)
	out.NodeMldsaValid = mldsa65.Verify(&nodePk, nodeMsg, nodeCtx, nodeSig)
	badSig := append([]byte(nil), nodeSig...)
	badSig[0] ^= 0x01
	out.NodeMldsaTampered = mldsa65.Verify(&nodePk, nodeMsg, nodeCtx, badSig)

	// 4. Generate a fresh CIRCL ML-DSA-65 key and sign for Node.js 24 verification.
	cPk, cSk, err := mldsa65.GenerateKey(nil)
	if err != nil {
		panic(err)
	}
	cSig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(cSk, mustHex(in.SignMsgHex), mustHex(in.SignCtxHex), true, cSig); err != nil {
		panic(err)
	}
	out.CirclMldsaPkHex = hex.EncodeToString(cPk.Bytes())
	out.CirclMldsaSigHex = hex.EncodeToString(cSig)

	// 5. Encapsulate to Node.js 24 ML-KEM-768 public key using CIRCL.
	nKemPk, err := sch.UnmarshalBinaryPublicKey(mustHex(in.NodeMlkemPkHex))
	if err != nil {
		panic(err)
	}
	ct, ss, err := sch.Encapsulate(nKemPk)
	if err != nil {
		panic(err)
	}
	out.EncapCtHex = hex.EncodeToString(ct)
	out.EncapSsHex = hex.EncodeToString(ss)

	// 6. Generate a fresh CIRCL ML-KEM-768 key pair for Node.js 24 encapsulation -> CIRCL decapsulation.
	cKemPk, cKemSk, err := sch.GenerateKeyPair()
	if err != nil {
		panic(err)
	}
	cKemPkBytes, err := cKemPk.MarshalBinary()
	if err != nil {
		panic(err)
	}
	cKemDkBytes, err := cKemSk.MarshalBinary()
	if err != nil {
		panic(err)
	}
	out.CirclMlkemPkHex = hex.EncodeToString(cKemPkBytes)
	out.CirclMlkemDkHex = hex.EncodeToString(cKemDkBytes)

	_ = json.NewEncoder(os.Stdout).Encode(out)
}
`;

function crosscheck(circlDir) {
  const absDir = path.resolve(circlDir);
  assert.ok(fs.existsSync(path.join(absDir, 'go.mod')), 'Expected cloudflare/circl checkout with go.mod');

  // Collect ML-DSA-65 and ML-KEM-768 ACVP vectors and verify locally with Node.js 24 too.
  const mldsaAcvp = [];
  for (const group of mldsaPrompt.testGroups) {
    if (group.parameterSet !== 'ML-DSA-65') continue;
    const answers = mldsaExpected.testGroups.find((e) => e.tgId === group.tgId).tests;
    for (const tc of group.tests) {
      const expected = answers.find((e) => e.tcId === tc.tcId).testPassed;
      const key = crypto.createPublicKey({
        key: Buffer.from(tc.pk, 'hex'),
        format: 'raw-public',
        asymmetricKeyType: 'ml-dsa-65',
      });
      const nodeValid = crypto.verify(
        null,
        Buffer.from(tc.message, 'hex'),
        tc.context ? { key, context: Buffer.from(tc.context, 'hex') } : { key },
        Buffer.from(tc.signature, 'hex'),
      );
      assert.equal(nodeValid, expected, `Node ML-DSA-65 ACVP tcId ${tc.tcId} mismatch`);
      mldsaAcvp.push({
        tcId: tc.tcId,
        pkHex: tc.pk,
        msgHex: tc.message,
        ctxHex: tc.context || '',
        sigHex: tc.signature,
        expected,
      });
    }
  }
  assert.ok(mldsaAcvp.length >= 2, 'Expected bundled ML-DSA-65 ACVP vectors');

  const mlkemAcvp = [];
  for (const group of mlkemPrompt.testGroups) {
    if (group.parameterSet !== 'ML-KEM-768') continue;
    const answers = mlkemExpected.testGroups.find((e) => e.tgId === group.tgId).tests;
    for (const tc of group.tests) {
      const expected = answers.find((e) => e.tcId === tc.tcId).k.toLowerCase();
      const key = importExpandedMlKemPrivateKey('ML-KEM-768', Buffer.from(tc.dk, 'hex'));
      const nodeSs = crypto.decapsulate(key, Buffer.from(tc.c, 'hex')).toString('hex');
      assert.equal(nodeSs, expected, `Node ML-KEM-768 ACVP tcId ${tc.tcId} mismatch`);
      mlkemAcvp.push({
        tcId: tc.tcId,
        dkHex: tc.dk,
        ctHex: tc.c,
        expected,
      });
    }
  }
  assert.ok(mlkemAcvp.length >= 2, 'Expected bundled ML-KEM-768 ACVP vectors');

  // Fresh ephemeral Node.js 24 keys for bidirectional cross-library verification.
  const nodeDsa = crypto.generateKeyPairSync('ml-dsa-65');
  const msg = Buffer.from('node-pg-defense/circl-cross-library-interop/v0.33.0', 'utf8');
  const ctx = Buffer.from('npd-circl-v1', 'ascii');
  const nodeSig = crypto.sign(null, msg, { key: nodeDsa.privateKey, context: ctx });
  const nodeKem = crypto.generateKeyPairSync('ml-kem-768');

  const tmpSubdir = fs.mkdtempSync(path.join(absDir, 'npd_circl_harness_'));
  const goFile = path.join(tmpSubdir, 'main.go');
  const relGoFile = './' + path.relative(absDir, goFile).replace(/\\/g, '/');
  try {
    fs.writeFileSync(goFile, GO_HARNESS, 'utf8');
    const payload = {
      mldsaAcvp,
      mlkemAcvp,
      nodeMldsa: {
        pkHex: nodeDsa.publicKey.export({ format: 'raw-public' }).toString('hex'),
        msgHex: msg.toString('hex'),
        ctxHex: ctx.toString('hex'),
        sigHex: nodeSig.toString('hex'),
      },
      nodeMlkemPkHex: nodeKem.publicKey.export({ format: 'raw-public' }).toString('hex'),
      signMsgHex: msg.toString('hex'),
      signCtxHex: ctx.toString('hex'),
    };
    const r1 = spawnSync('go', ['run', relGoFile, 'round1'], {
      cwd: absDir,
      input: JSON.stringify(payload),
      encoding: 'utf8',
      timeout: 120000,
      maxBuffer: 4 * 1024 * 1024,
    });
    assert.equal(r1.status, 0, 'CIRCL round1 failed: ' + (r1.stderr || r1.stdout));
    const out1 = JSON.parse(r1.stdout);
    assert.equal(out1.mldsaAcvpChecked, mldsaAcvp.length);
    assert.equal(out1.mlkemAcvpChecked, mlkemAcvp.length);
    assert.equal(out1.nodeMldsaValid, true, 'CIRCL rejected valid Node.js ML-DSA-65 signature');
    assert.equal(out1.nodeMldsaTampered, false, 'CIRCL accepted tampered Node.js ML-DSA-65 signature');

    // Verify CIRCL's ML-DSA-65 signature using Node.js 24 native crypto (valid + tampered).
    const circlDsaPub = crypto.createPublicKey({
      key: Buffer.from(out1.circlMldsaPkHex, 'hex'),
      format: 'raw-public',
      asymmetricKeyType: 'ml-dsa-65',
    });
    const circlSigBuf = Buffer.from(out1.circlMldsaSigHex, 'hex');
    assert.equal(crypto.verify(null, msg, { key: circlDsaPub, context: ctx }, circlSigBuf), true);
    const badCirclSig = Buffer.from(circlSigBuf);
    badCirclSig[0] ^= 0x01;
    assert.equal(crypto.verify(null, msg, { key: circlDsaPub, context: ctx }, badCirclSig), false);

    // Node.js decapsulates CIRCL's ML-KEM-768 ciphertext.
    const nodeDecapSs = crypto.decapsulate(nodeKem.privateKey, Buffer.from(out1.encapCtHex, 'hex'));
    assert.equal(nodeDecapSs.toString('hex'), out1.encapSsHex, 'Node decapsulate disagreed with CIRCL encapsulate');

    // Node.js encapsulates to CIRCL's ML-KEM-768 public key; CIRCL decapsulates.
    const circlKemPub = crypto.createPublicKey({
      key: Buffer.from(out1.circlMlkemPkHex, 'hex'),
      format: 'raw-public',
      asymmetricKeyType: 'ml-kem-768',
    });
    const { ciphertext: nodeCt, sharedKey: nodeSs } = crypto.encapsulate(circlKemPub);
    const r2 = spawnSync('go', ['run', relGoFile, 'decap'], {
      cwd: absDir,
      input: JSON.stringify({ dkHex: out1.circlMlkemDkHex, ctHex: nodeCt.toString('hex') }),
      encoding: 'utf8',
      timeout: 60000,
      maxBuffer: 1024 * 1024,
    });
    assert.equal(r2.status, 0, 'CIRCL decap failed: ' + (r2.stderr || r2.stdout));
    const out2 = JSON.parse(r2.stdout);
    assert.equal(out2.ssHex, nodeSs.toString('hex'), 'CIRCL decapsulate disagreed with Node encapsulate');

    console.log(
      `Node.js 24 (OpenSSL) and cloudflare/circl (Go) agree on ${mldsaAcvp.length} ML-DSA-65 ACVP, ` +
      `${mlkemAcvp.length} ML-KEM-768 ACVP, and bidirectional ML-DSA-65 + ML-KEM-768 interoperability.`,
    );
  } finally {
    fs.rmSync(tmpSubdir, { recursive: true, force: true });
  }
}

if (process.argv.length !== 3) {
  console.error('Usage: node scripts/crosscheck-circl.cjs <cloudflare-circl-directory>');
  process.exitCode = 1;
} else {
  crosscheck(process.argv[2]);
}
