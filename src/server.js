'use strict';

require('dotenv').config();

const express = require('express');
const path = require('path');
const { AUTH_MODES, getPublicConfig, loadRuntimeConfig } = require('./config');
const {
  DEFAULT_ENDPOINT_ID,
  MLE_DIRECTORY_SOURCE,
  getEndpointUrl,
  getGatewayBaseUrl,
  getMleEndpointById,
  listMleEndpoints,
  resolveEndpointPath
} = require('./mle-endpoints');
const { getTokenizeSamplePayload } = require('./tokenize-preset');
const { getPaymentCredentialsSamplePayload } = require('./payment-credentials-preset');
const { executeMleRequest } = require('./cybs-mle-demo');
const { decryptOperationJoseResponse } = require('./jose-response-decryptor');

const app = express();
const runtime = loadRuntimeConfig();
const defaultEndpoint = getMleEndpointById(DEFAULT_ENDPOINT_ID);
let activeExecution = false;

app.disable('x-powered-by');
app.use(express.json({ limit: '512kb' }));
app.use(express.static(path.join(__dirname, '..', 'public'), { extensions: ['html'] }));

app.get('/api/config', (_req, res) => {
  const defaultPath = resolveEndpointPath(defaultEndpoint);
  const gatewayBaseUrl = getGatewayBaseUrl(runtime.runEnvironment);
  res.json({
    ...getPublicConfig(),
    gateway: {
      runEnvironment: runtime.runEnvironment,
      baseUrl: gatewayBaseUrl,
      locked: true,
      note: 'The Node server resolves the selected operation, HTTP method, path template, and configured gateway host. The browser cannot submit a custom URL.'
    },
    endpointDirectory: {
      source: MLE_DIRECTORY_SOURCE,
      note: 'This focused lab intentionally exposes only Tokenize and v3 Payment Credentials from CyberSource’s published MLE endpoint matrix.',
      endpoints: listMleEndpoints(),
      defaultEndpointId: DEFAULT_ENDPOINT_ID
    },
    presets: {
      tokenize: getTokenizeSamplePayload(),
      paymentCredentials: getPaymentCredentialsSamplePayload()
    },
    defaults: {
      authMode: AUTH_MODES.SHARED_SECRET,
      endpointId: DEFAULT_ENDPOINT_ID,
      method: defaultEndpoint.method,
      path: defaultPath,
      url: getEndpointUrl(runtime.runEnvironment, defaultPath),
      payload: getTokenizeSamplePayload()
    }
  });
});

app.post('/api/decrypt-jwe-response', async (req, res) => {
  try {
    const result = await decryptOperationJoseResponse(req.body?.response);
    res.json({ ok: true, result });
  } catch (error) {
    res.status(422).json({
      ok: false,
      error: {
        name: error.name || 'Error',
        message: error.message || String(error),
        details: error.details || null
      }
    });
  }
});

app.post('/api/execute', async (req, res) => {
  if (activeExecution) {
    return res.status(429).json({
      ok: false,
      error: 'This learning demo processes one trace at a time. Retry after the current request completes.'
    });
  }

  activeExecution = true;
  try {
    const { authMode, endpointId, tokenId, responseMleEnabled, payload } = req.body || {};
    const result = await executeMleRequest({
      authMode,
      endpointId,
      tokenId,
      responseMleEnabled: Boolean(responseMleEnabled),
      payload
    });
    res.status(result.ok ? 200 : 422).json(result);
  } catch (error) {
    res.status(400).json({
      ok: false,
      error: error.message || String(error)
    });
  } finally {
    activeExecution = false;
  }
});

app.get('*', (_req, res) => res.sendFile(path.join(__dirname, '..', 'public', 'index.html')));

app.listen(runtime.port, () => {
  const defaultPath = resolveEndpointPath(defaultEndpoint);
  console.log(`CyberSource MLE demo listening at http://localhost:${runtime.port}`);
  console.log(`Default gateway: ${getGatewayBaseUrl(runtime.runEnvironment)}`);
  console.log(`Default endpoint: ${getEndpointUrl(runtime.runEnvironment, defaultPath)}`);
  console.log('Credentials are read only from .env; they are never sent to the browser.');
});
