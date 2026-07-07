'use strict';

/**
 * Intentionally small endpoint directory for this local learning lab.
 *
 * Source of the Request/Response MLE policy:
 * https://developer.cybersource.com/products/authentication.html
 *
 * The lab exposes exactly two Token Management operations:
 *   1. POST /tms/v2/tokenize
 *   2. POST /tms/v3/tokens/{tokenId}/payment-credentials
 *
 * Do not broaden this list from browser input. The server resolves the selected
 * endpoint and its path parameters itself before the SDK is invoked.
 */
const MLE_ENDPOINTS = Object.freeze([
  Object.freeze({
    id: 'tms-tokenize',
    product: 'Token Management',
    label: 'Tokenize',
    sdkOperation: 'TokenManagementApi.tokenize',
    method: 'POST',
    pathTemplate: '/tms/v2/tokenize',
    pathParameters: [],
    requestMle: 'Mandatory',
    responseMle: 'Not enabled',
    payloadPreset: 'tokenize',
    contentTypes: ['application/json', 'application/json; charset=utf-8'],
    accepts: ['application/json', 'application/hal+json'],
    returnType: 'Object',
    apiResponse: 'JSON response. Platform Response MLE is not enabled for this endpoint.'
  }),
  Object.freeze({
    id: 'tms-v3-payment-credentials',
    product: 'Token Management',
    label: 'Generate payment credentials (v3)',
    sdkOperation: 'NetworkTokensApi.postTokenPaymentCredentialsV3',
    method: 'POST',
    pathTemplate: '/tms/v3/tokens/{tokenId}/payment-credentials',
    pathParameters: ['tokenId'],
    requestMle: 'Optional',
    responseMle: 'Not enabled',
    payloadPreset: 'paymentCredentials',
    contentTypes: ['application/json;charset=utf-8'],
    accepts: ['application/jose;charset=utf-8'],
    returnType: 'String',
    apiResponse: 'The operation returns payment credentials as application/jose (an operation-specific JWE response). This is distinct from platform Response MLE / encryptedResponse.'
  })
]);

const DEFAULT_ENDPOINT_ID = 'tms-tokenize';
const DEFAULT_RUN_ENVIRONMENT = 'apitest.cybersource.com';
const MLE_DIRECTORY_SOURCE = 'https://developer.cybersource.com/products/authentication.html';

function assertRunEnvironment(runEnvironment) {
  const host = String(runEnvironment || '').trim();
  if (!host || host.includes('://') || host.includes('/') || host.includes('?') || host.includes('#')) {
    throw new Error('CYBS_RUN_ENVIRONMENT must be a hostname such as apitest.cybersource.com.');
  }
  return host;
}

function getGatewayBaseUrl(runEnvironment = DEFAULT_RUN_ENVIRONMENT) {
  return `https://${assertRunEnvironment(runEnvironment)}`;
}

function getEndpointUrl(runEnvironment, endpointPath) {
  const endpoint = String(endpointPath || '').trim();
  if (!endpoint.startsWith('/') || endpoint.startsWith('//') || endpoint.includes('{') || endpoint.includes('}')) {
    throw new Error('Endpoint path must be fully resolved and begin with exactly one slash.');
  }
  return new URL(endpoint, `${getGatewayBaseUrl(runEnvironment)}/`).toString();
}

function getEndpointTemplateUrl(runEnvironment, pathTemplate) {
  const template = String(pathTemplate || '').trim();
  if (!template.startsWith('/') || template.startsWith('//')) {
    throw new Error('Endpoint path template must begin with exactly one slash.');
  }
  return `${getGatewayBaseUrl(runEnvironment)}${template}`;
}

function listMleEndpoints() {
  return MLE_ENDPOINTS.map((endpoint) => ({
    ...endpoint,
    pathParameters: [...endpoint.pathParameters],
    contentTypes: [...endpoint.contentTypes],
    accepts: [...endpoint.accepts]
  }));
}

function getMleEndpointById(id) {
  return MLE_ENDPOINTS.find((endpoint) => endpoint.id === id) || null;
}

function normalizePathParameter(name, rawValue) {
  const value = String(rawValue ?? '').trim();
  const label = name === 'tokenId' ? 'Token ID' : name;
  if (!value) {
    throw new Error(`${label} is required for this endpoint.`);
  }
  if (value.length > 512) {
    throw new Error(`${label} is too long.`);
  }
  if (/[\u0000-\u001F\u007F]/.test(value)) {
    throw new Error(`${label} contains an unsupported control character.`);
  }
  return value;
}

function resolveEndpointPath(endpointOrId, pathValues = {}) {
  const endpoint = typeof endpointOrId === 'string'
    ? getMleEndpointById(endpointOrId)
    : endpointOrId;

  if (!endpoint) {
    throw new Error('Select one of the two supported endpoints.');
  }

  return endpoint.pathTemplate.replace(/\{([A-Za-z0-9_-]+)\}/g, (_match, parameterName) => {
    const value = normalizePathParameter(parameterName, pathValues[parameterName]);
    return encodeURIComponent(value);
  });
}

module.exports = {
  DEFAULT_ENDPOINT_ID,
  DEFAULT_RUN_ENVIRONMENT,
  MLE_DIRECTORY_SOURCE,
  getEndpointTemplateUrl,
  getEndpointUrl,
  getGatewayBaseUrl,
  getMleEndpointById,
  listMleEndpoints,
  resolveEndpointPath
};
