'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  DEFAULT_ENDPOINT_ID,
  getEndpointUrl,
  getMleEndpointById,
  listMleEndpoints,
  resolveEndpointPath
} = require('../src/mle-endpoints');

test('the focused lab lists only Tokenize and v3 Payment Credentials', () => {
  const endpoints = listMleEndpoints();
  assert.equal(endpoints.length, 2);
  assert.deepEqual(endpoints.map((endpoint) => endpoint.id), [
    'tms-tokenize',
    'tms-v3-payment-credentials'
  ]);
  assert.equal(DEFAULT_ENDPOINT_ID, 'tms-tokenize');
});

test('Tokenize resolves to the locked sandbox default', () => {
  const endpoint = getMleEndpointById('tms-tokenize');
  const path = resolveEndpointPath(endpoint);
  assert.equal(path, '/tms/v2/tokenize');
  assert.equal(getEndpointUrl('apitest.cybersource.com', path), 'https://apitest.cybersource.com/tms/v2/tokenize');
  assert.equal(endpoint.requestMle, 'Mandatory');
});

test('Payment Credentials requires and URL-encodes tokenId', () => {
  const endpoint = getMleEndpointById('tms-v3-payment-credentials');
  assert.throws(() => resolveEndpointPath(endpoint), /Token ID is required/);
  assert.equal(
    resolveEndpointPath(endpoint, { tokenId: 'token / id' }),
    '/tms/v3/tokens/token%20%2F%20id/payment-credentials'
  );
  assert.equal(endpoint.method, 'POST');
  assert.equal(endpoint.requestMle, 'Optional');
  assert.equal(endpoint.responseMle, 'Not enabled');
});
