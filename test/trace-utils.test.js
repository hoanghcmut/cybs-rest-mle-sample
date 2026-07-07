'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { decodeCompactJwt, decodeCompactJweHeader, sha256Base64 } = require('../src/trace-utils');

test('decodes compact JWT header and payload without verifying signature', () => {
  const encode = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
  const token = `${encode({ alg: 'HS256', kid: 'key-1' })}.${encode({ iss: 'merchant', digest: 'abc' })}.signature`;
  assert.deepEqual(decodeCompactJwt(token), {
    header: { alg: 'HS256', kid: 'key-1' },
    payload: { iss: 'merchant', digest: 'abc' }
  });
});

test('decodes compact JWE protected header', () => {
  const header = Buffer.from(JSON.stringify({ alg: 'RSA-OAEP-256', enc: 'A256GCM' })).toString('base64url');
  assert.deepEqual(decodeCompactJweHeader(`${header}.encryptedKey.iv.ciphertext.tag`), {
    alg: 'RSA-OAEP-256', enc: 'A256GCM'
  });
});

test('creates a deterministic SHA-256 base64 digest', () => {
  assert.equal(sha256Base64('abc'), 'ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=');
});
