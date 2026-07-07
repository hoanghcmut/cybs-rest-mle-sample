'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { getPaymentCredentialsSamplePayload } = require('../src/payment-credentials-preset');

test('returns an editable clone of the v3 Payment Credentials example payload', () => {
  const first = getPaymentCredentialsSamplePayload();
  const second = getPaymentCredentialsSamplePayload();
  assert.deepEqual(first, {
    paymentCredentialType: 'CRYPTOGRAM',
    transactionType: 'ECOM',
    clientCorrelationId: 'PC-DEMO-001'
  });
  first.clientCorrelationId = 'mutated';
  assert.equal(second.clientCorrelationId, 'PC-DEMO-001');
});
