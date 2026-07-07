'use strict';

const CyberSource = require('cybersource-rest-client');
const axios = require('axios');
// The client SDK performs its generated endpoint MLE through this internal module.
// This demo uses it explicitly so a generic raw REST endpoint can be inspected step by step.
const MLEUtility = require('cybersource-rest-client/src/authentication/util/MLEUtility');
const { buildMerchantConfig } = require('./config');
const { inspectAndDecryptOperationJoseResponse } = require('./jose-response-decryptor');
const { getEndpointUrl, getMleEndpointById, resolveEndpointPath } = require('./mle-endpoints');

// SDK 0.0.80's ApiClient error path expects error.response.data. Axios does not
// populate response for DNS/connectivity failures, so normalize that shape here.
// This preserves an educational trace instead of allowing an unhandled rejection
// when the local machine cannot reach the configured gateway.
let networkErrorNormalizerInstalled = false;
function installNetworkErrorNormalizer() {
  if (networkErrorNormalizerInstalled) return;
  axios.interceptors.response.use(
    (response) => response,
    (error) => {
      if (!error.response) {
        error.response = {
          status: 0,
          statusText: error.code || 'NETWORK_ERROR',
          headers: {},
          data: {
            error: {
              type: 'network_error',
              code: error.code || null,
              message: error.message || 'Unable to reach the configured CyberSource environment.'
            }
          }
        };
      }
      return Promise.reject(error);
    }
  );
  networkErrorNormalizerInstalled = true;
}

const {
  decodeCompactJweHeader,
  decodeCompactJwt,
  nowIso,
  serializeError,
  sha256Base64
} = require('./trace-utils');

function validateRequest({ payload, endpointId, tokenId, responseMleEnabled, runEnvironment }) {
  const selectedEndpoint = getMleEndpointById(endpointId);
  if (!selectedEndpoint) {
    throw new Error('Select one of the two supported Token Management endpoints.');
  }

  const path = resolveEndpointPath(selectedEndpoint, { tokenId });
  const url = getEndpointUrl(runEnvironment, path);
  const normalizedMethod = selectedEndpoint.method;

  if (payload === undefined || payload === null || Array.isArray(payload) || typeof payload !== 'object') {
    throw new Error('Payload must be a JSON object for this POST request.');
  }
  if (selectedEndpoint.responseMle === 'Not enabled' && responseMleEnabled) {
    throw new Error(`Response MLE is not enabled for ${selectedEndpoint.pathTemplate} in the CyberSource MLE endpoint matrix.`);
  }

  return {
    method: normalizedMethod,
    path,
    url,
    endpoint: selectedEndpoint,
    pathParameters: selectedEndpoint.pathParameters.reduce((result, name) => {
      if (name === 'tokenId') result.tokenId = String(tokenId).trim();
      return result;
    }, {})
  };
}

function createTrace({ authMode, method, path, url, payload, responseMleEnabled, merchantConfig, endpoint, pathParameters }) {
  return {
    generatedAt: nowIso(),
    authMode,
    request: {
      method,
      url,
      path,
      pathParameters,
      plaintextPayload: payload,
      plaintextJson: method === 'GET' ? null : JSON.stringify(payload),
      responseMleEnabled: Boolean(responseMleEnabled),
      endpointPolicy: {
        product: endpoint.product,
        label: endpoint.label,
        requestMle: endpoint.requestMle,
        responseMle: endpoint.responseMle,
        apiResponse: endpoint.apiResponse
      }
    },
    steps: [
      {
        id: '01-config',
        title: 'Create SDK merchant configuration',
        state: 'complete',
        detail: {
          authenticationType: merchantConfig.authenticationType,
          jwtKeyType: merchantConfig.jwtKeyType || 'P12',
          runEnvironment: merchantConfig.runEnvironment,
          targetUrl: url,
          requestMleEnabled: merchantConfig.enableRequestMLEForOptionalApisGlobally,
          responseMleEnabled: merchantConfig.enableResponseMleGlobally,
          requestMleCertificateSource: merchantConfig.mleForRequestPublicCertPath || 'JWT P12 / request MLE alias',
          requestMleKeyAlias: merchantConfig.requestmleKeyAlias || merchantConfig.requestMleKeyAlias || 'CyberSource_SJC_US',
          endpointPolicy: { product: endpoint.product, requestMle: endpoint.requestMle, responseMle: endpoint.responseMle },
          sdkOperation: endpoint.sdkOperation,
          apiResponse: endpoint.apiResponse
        }
      },
      {
        id: '02-mle',
        title: 'Encrypt payload as compact JWE',
        state: 'pending',
        detail: null
      },
      {
        id: '03-jwt',
        title: 'Generate JWT v2 and bind the encrypted body digest',
        state: 'pending',
        detail: null
      },
      {
        id: '04-http',
        title: 'Send SDK REST request',
        state: 'pending',
        detail: null
      },
      {
        id: '05-response',
        title: 'Receive response and decrypt endpoint JWE when present',
        state: 'pending',
        detail: null
      }
    ]
  };
}

function setStep(trace, id, state, detail) {
  const step = trace.steps.find((item) => item.id === id);
  if (step) {
    step.state = state;
    step.detail = detail;
  }
}

function sdkCall(apiClient, { path, method, encryptedBody, responseMleEnabled, endpoint }) {
  return new Promise((resolve) => {
    apiClient.callApi(
      path,
      method,
      {},
      {},
      {},
      {},
      encryptedBody,
      [],
      endpoint.contentTypes,
      endpoint.accepts,
      endpoint.returnType === 'String' ? 'String' : Object,
      Boolean(responseMleEnabled),
      (error, data, response) => resolve({ error, data, response })
    );
  });
}

function responsePayloadFromSuccess(result) {
  return result.data ?? result.response?.body ?? result.response?.data ?? null;
}

function responsePayloadFromError(error) {
  return error?.response?.body ?? error?.response?.data ?? error?.body ?? null;
}

async function inspectEndpointJoseResponse(payload) {
  // Tokenize normally returns JSON and produces detected:false. Payment
  // Credentials v3 returns application/jose, so this captures and decrypts a
  // raw compact JWE or the documented { response: "<compact JWE>" } envelope.
  return inspectAndDecryptOperationJoseResponse(payload);
}

/**
 * Execute one local/demo request. The caller serializes calls because the SDK MLE
 * module is temporarily wrapped to reveal the response envelope before it decrypts.
 */
async function executeMleRequest(input) {
  installNetworkErrorNormalizer();
  const { authMode, responseMleEnabled = false } = input;
  const merchantConfig = buildMerchantConfig({ authMode, responseMleEnabled });
  const { method, path, url, endpoint, pathParameters } = validateRequest({
    ...input,
    runEnvironment: merchantConfig.runEnvironment
  });
  const payload = input.payload || {};
  const trace = createTrace({ authMode, method, path, url, payload, responseMleEnabled, merchantConfig, endpoint, pathParameters });

  const apiClient = new CyberSource.ApiClient();
  apiClient.setConfiguration(merchantConfig);
  apiClient.timeout = 60000;

  const originalAuthenticationHeader = apiClient.callAuthenticationHeader.bind(apiClient);
  apiClient.callAuthenticationHeader = (httpMethod, requestTarget, requestBody, headers, responseMLE) => {
    const signedHeaders = originalAuthenticationHeader(httpMethod, requestTarget, requestBody, headers, responseMLE);
    const authorization = signedHeaders.Authorization || signedHeaders.authorization || null;
    const token = authorization ? authorization.replace(/^Bearer\s+/i, '') : null;
    setStep(trace, '03-jwt', 'complete', {
      requestTarget,
      bodyDigestSha256Base64: method === 'GET' ? null : sha256Base64(requestBody),
      authorization,
      decodedJwt: decodeCompactJwt(token),
      note: 'The JWT digest is calculated from the exact encryptedRequest HTTP body below, not from plaintext JSON.'
    });
    return signedHeaders;
  };

  const originalDecrypt = MLEUtility.checkAndDecryptEncryptedResponse;
  MLEUtility.checkAndDecryptEncryptedResponse = function wrappedDecrypt(responseBody, config) {
    if (responseBody && typeof responseBody === 'object' && responseBody.encryptedResponse) {
      trace.responseEncryptedEnvelope = responseBody;
    }
    return originalDecrypt.call(MLEUtility, responseBody, config)
      .then((decrypted) => {
        trace.responseWasDecryptedBySdk = Boolean(responseBody?.encryptedResponse);
        return decrypted;
      });
  };

  try {
    let encryptedBody = null;
    if (method === 'GET') {
      setStep(trace, '02-mle', 'skipped', { reason: 'GET does not carry a request payload in this demo.' });
    } else {
      encryptedBody = await MLEUtility.encryptRequestPayload(apiClient.merchantConfig, payload);
      const compactJwe = encryptedBody.encryptedRequest;
      setStep(trace, '02-mle', 'complete', {
        envelope: encryptedBody,
        protectedHeader: decodeCompactJweHeader(compactJwe),
        plaintextBytes: Buffer.byteLength(JSON.stringify(payload), 'utf8'),
        compactJweBytes: Buffer.byteLength(compactJwe, 'utf8'),
        note: 'The SDK uses RSA-OAEP-256 + A256GCM and sends this object as the HTTP JSON body.'
      });
    }

    setStep(trace, '04-http', 'running', {
      url,
      method
    });

    const result = await sdkCall(apiClient, {
      path,
      method,
      encryptedBody,
      responseMleEnabled,
      endpoint
    });

    if (result.error) {
      const rawErrorResponse = responsePayloadFromError(result.error);
      const operationJweDecryption = await inspectEndpointJoseResponse(rawErrorResponse);
      setStep(trace, '04-http', 'failed', serializeError(result.error));
      setStep(trace, '05-response', 'complete', {
        httpStatus: result.error.status || result.error.statusCode || result.error.response?.status || null,
        encryptedResponseEnvelope: trace.responseEncryptedEnvelope || null,
        responseMlePolicy: endpoint.responseMle,
        apiResponse: endpoint.apiResponse,
        decryptedBySdk: Boolean(trace.responseWasDecryptedBySdk),
        operationJweDecryption,
        response: serializeError(result.error)
      });
      return { ok: false, trace };
    }

    const rawSuccessResponse = responsePayloadFromSuccess(result);
    const operationJweDecryption = await inspectEndpointJoseResponse(rawSuccessResponse);
    setStep(trace, '04-http', 'complete', {
      httpStatus: result.response?.status || null,
      headers: result.response?.headers || null
    });
    setStep(trace, '05-response', 'complete', {
      httpStatus: result.response?.status || null,
      encryptedResponseEnvelope: trace.responseEncryptedEnvelope || null,
      responseMlePolicy: endpoint.responseMle,
      apiResponse: endpoint.apiResponse,
      decryptedBySdk: Boolean(trace.responseWasDecryptedBySdk),
      operationJweDecryption,
      response: rawSuccessResponse
    });

    return { ok: true, trace };
  } catch (error) {
    setStep(trace, '02-mle', 'failed', serializeError(error));
    setStep(trace, '04-http', 'skipped', { reason: 'No HTTP request was sent because setup/encryption failed.' });
    setStep(trace, '05-response', 'skipped', { reason: 'No gateway response.' });
    return { ok: false, trace };
  } finally {
    MLEUtility.checkAndDecryptEncryptedResponse = originalDecrypt;
  }
}

module.exports = {
  executeMleRequest,
  validateRequest
};
