'use strict';

/**
 * Minimal v3 Payment Credentials request. All fields are editable in the UI.
 * The token identifier belongs in the URL path, not in this JSON body.
 */
const PAYMENT_CREDENTIALS_SAMPLE_PAYLOAD = Object.freeze({
  paymentCredentialType: 'CRYPTOGRAM',
  transactionType: 'ECOM',
  clientCorrelationId: 'PC-DEMO-001'
});

function getPaymentCredentialsSamplePayload() {
  return JSON.parse(JSON.stringify(PAYMENT_CREDENTIALS_SAMPLE_PAYLOAD));
}

module.exports = { getPaymentCredentialsSamplePayload };
