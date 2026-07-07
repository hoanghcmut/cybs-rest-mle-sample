'use strict';

const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const test = require('node:test');
const { CompactEncrypt } = require('jose');
const {
  decryptOperationJoseResponse,
  extractCompactJwe,
  inspectAndDecryptOperationJoseResponse
} = require('../src/jose-response-decryptor');

async function withEnvironment(entries, callback) {
  const previous = Object.fromEntries(Object.keys(entries).map((key) => [key, process.env[key]]));
  try {
    for (const [key, value] of Object.entries(entries)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    return await callback();
  } finally {
    for (const [key, value] of Object.entries(previous)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
}

async function makeFixture({ encrypted = false } = {}) {
  const temporaryDirectory = fs.mkdtempSync(path.join(os.tmpdir(), 'cybs-jwe-test-'));
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const passphrase = encrypted ? 'test-key-password' : '';
  const privateKeyPem = encrypted
    ? privateKey.export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase })
    : privateKey.export({ type: 'pkcs8', format: 'pem' });
  const fileName = encrypted ? 'response-encrypted.pem' : 'response.pem';
  fs.writeFileSync(path.join(temporaryDirectory, fileName), privateKeyPem, { mode: 0o600 });

  const plaintext = JSON.stringify({ credential: 'demo-credential', amount: '10.00' });
  const compactJwe = await new CompactEncrypt(Buffer.from(plaintext, 'utf8'))
    .setProtectedHeader({ alg: 'RSA-OAEP-256', enc: 'A256GCM', cty: 'json', kid: 'test-kid' })
    .encrypt(publicKey);

  return { temporaryDirectory, fileName, passphrase, plaintext, compactJwe };
}

test('extracts a JWE from the documented response envelope', async (t) => {
  const fixture = await makeFixture();
  t.after(() => fs.rmSync(fixture.temporaryDirectory, { recursive: true, force: true }));

  const extracted = extractCompactJwe({ response: fixture.compactJwe });
  assert.equal(extracted.source, 'response.response');
  assert.equal(extracted.compactJwe, fixture.compactJwe);
  assert.deepEqual(extracted.protectedHeader, {
    alg: 'RSA-OAEP-256',
    enc: 'A256GCM',
    cty: 'json',
    kid: 'test-kid'
  });
});

test('decrypts a response JWE with a PEM private key configured in resources-style env variables', async (t) => {
  const fixture = await makeFixture();
  t.after(() => fs.rmSync(fixture.temporaryDirectory, { recursive: true, force: true }));

  await withEnvironment({
    CYBS_JOSE_RESPONSE_KEYS_DIRECTORY: fixture.temporaryDirectory,
    CYBS_JOSE_RESPONSE_PRIVATE_KEY_FILE_NAME: fixture.fileName,
    CYBS_JOSE_RESPONSE_PRIVATE_KEY_PASSWORD: '',
    CYBS_RESPONSE_MLE_KEY_PATH: undefined,
    CYBS_RESPONSE_MLE_KEY_PASSWORD: undefined
  }, async () => {
    const result = await decryptOperationJoseResponse(JSON.stringify({ response: fixture.compactJwe }));
    assert.equal(result.source, 'response.response');
    assert.equal(result.plaintext, fixture.plaintext);
    assert.deepEqual(result.plaintextJson, { credential: 'demo-credential', amount: '10.00' });
  });
});

test('supports an encrypted PKCS#8 PEM when its password is configured', async (t) => {
  const fixture = await makeFixture({ encrypted: true });
  t.after(() => fs.rmSync(fixture.temporaryDirectory, { recursive: true, force: true }));

  await withEnvironment({
    CYBS_JOSE_RESPONSE_KEYS_DIRECTORY: fixture.temporaryDirectory,
    CYBS_JOSE_RESPONSE_PRIVATE_KEY_FILE_NAME: fixture.fileName,
    CYBS_JOSE_RESPONSE_PRIVATE_KEY_PASSWORD: fixture.passphrase,
    CYBS_RESPONSE_MLE_KEY_PATH: undefined,
    CYBS_RESPONSE_MLE_KEY_PASSWORD: undefined
  }, async () => {
    const result = await inspectAndDecryptOperationJoseResponse(fixture.compactJwe);
    assert.equal(result.detected, true);
    assert.equal(result.decrypted, true);
    assert.equal(result.plaintext, fixture.plaintext);
  });
});
