'use strict';

const TOKENIZE_SAMPLE_PAYLOAD = Object.freeze({
  processingInformation: {
    actionList: ['TOKEN_CREATE'],
    actionTokenTypes: ['customer', 'shippingAddress', 'paymentInstrument', 'instrumentIdentifier']
  },
  tokenInformation: {
    customer: {
      buyerInformation: {
        merchantCustomerID: 'Your customer identifier',
        email: 'test@cybs.com'
      },
      clientReferenceInformation: {
        code: 'TC50171_3'
      },
      merchantDefinedInformation: [
        {
          name: 'data1',
          value: 'Your customer data'
        }
      ]
    },
    shippingAddress: {
      default: 'true',
      shipTo: {
        firstName: 'John',
        lastName: 'Doe',
        company: 'Cybersource Developer Center',
        address1: '1 Market St',
        locality: 'San Francisco',
        administrativeArea: 'CA',
        postalCode: '94105',
        country: 'US',
        email: 'test@cybs.com',
        phoneNumber: '4158880000'
      }
    },
    paymentInstrument: {
      default: 'true',
      card: {
        expirationMonth: '12',
        expirationYear: '2031',
        type: '001'
      },
      billTo: {
        firstName: 'John',
        lastName: 'Doe',
        company: 'Cybersource Developer Center',
        address1: '1 Market St',
        locality: 'San Francisco',
        administrativeArea: 'CA',
        postalCode: '94105',
        country: 'US',
        email: 'test@cybs.com',
        phoneNumber: '4158880000'
      }
    },
    instrumentIdentifier: {
      type: 'enrollable card',
      card: {
        number: '4622943123116478',
        expirationMonth: '12',
        expirationYear: '2026'
      }
    }
  }
});

function getTokenizeSamplePayload() {
  return JSON.parse(JSON.stringify(TOKENIZE_SAMPLE_PAYLOAD));
}

module.exports = { getTokenizeSamplePayload };
