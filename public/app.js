'use strict';

const els = {
  authMode: document.querySelector('#authMode'),
  responseMleEnabled: document.querySelector('#responseMleEnabled'),
  responseMleHint: document.querySelector('#responseMleHint'),
  modeStatus: document.querySelector('#modeStatus'),
  environmentPill: document.querySelector('#environmentPill'),
  defaultTargetUrl: document.querySelector('#defaultTargetUrl'),
  endpointPicker: document.querySelector('#endpointPicker'),
  endpointPolicy: document.querySelector('#endpointPolicy'),
  endpointDirectoryNote: document.querySelector('#endpointDirectoryNote'),
  tokenIdField: document.querySelector('#tokenIdField'),
  tokenId: document.querySelector('#tokenId'),
  tokenIdHint: document.querySelector('#tokenIdHint'),
  method: document.querySelector('#method'),
  methodHint: document.querySelector('#methodHint'),
  endpointUrl: document.querySelector('#endpointUrl'),
  targetUrlHint: document.querySelector('#targetUrlHint'),
  payload: document.querySelector('#payload'),
  sendButton: document.querySelector('#sendButton'),
  formError: document.querySelector('#formError'),
  trace: document.querySelector('#trace'),
  resultStatus: document.querySelector('#resultStatus'),
  loadTokenizePreset: document.querySelector('#loadTokenizePreset'),
  joseKeyStatus: document.querySelector('#joseKeyStatus'),
  joseKeyHint: document.querySelector('#joseKeyHint'),
  joseResponseInput: document.querySelector('#joseResponseInput'),
  decryptJoseButton: document.querySelector('#decryptJoseButton'),
  joseDecryptError: document.querySelector('#joseDecryptError'),
  joseDecryptionResult: document.querySelector('#joseDecryptionResult'),
  stepTemplate: document.querySelector('#stepTemplate')
};

let config;

function pretty(value) {
  return JSON.stringify(value, null, 2);
}

function getEndpointById(id = els.endpointPicker.value) {
  return config?.endpointDirectory?.endpoints?.find((endpoint) => endpoint.id === id) || null;
}

function statusClass(value) {
  return String(value || '').toLowerCase().replace(/\s+/g, '-');
}

function getTemplateUrl(endpoint) {
  return `${config.gateway.baseUrl}${endpoint.pathTemplate}`;
}

function getResolvedUrl(endpoint) {
  if (!endpoint.pathParameters.includes('tokenId')) return `${config.gateway.baseUrl}${endpoint.pathTemplate}`;
  const tokenId = els.tokenId.value.trim();
  if (!tokenId) return getTemplateUrl(endpoint);
  return `${config.gateway.baseUrl}${endpoint.pathTemplate.replace('{tokenId}', encodeURIComponent(tokenId))}`;
}

function renderEndpointDirectory() {
  els.endpointPicker.replaceChildren();
  config.endpointDirectory.endpoints.forEach((endpoint) => {
    const option = document.createElement('option');
    option.value = endpoint.id;
    option.textContent = `${endpoint.label} — ${endpoint.pathTemplate} · Request ${endpoint.requestMle} · Response ${endpoint.responseMle}`;
    els.endpointPicker.append(option);
  });
}

function renderResponseMleAvailability(endpoint) {
  const hasKey = Boolean(config.responseMle.available);
  const supportedByEndpoint = endpoint.responseMle !== 'Not enabled';
  const enabled = hasKey && supportedByEndpoint;
  els.responseMleEnabled.disabled = !enabled;
  if (!enabled) els.responseMleEnabled.checked = false;

  if (endpoint.responseMle === 'Not enabled') {
    els.responseMleHint.textContent = `Platform Response MLE is not enabled for ${endpoint.pathTemplate}. ${endpoint.id === 'tms-v3-payment-credentials' ? 'Its API response is still application/jose, which is an operation-specific JWE and not an encryptedResponse envelope.' : ''}`;
  } else if (!hasKey) {
    els.responseMleHint.textContent = 'Response MLE key is not configured. Request MLE remains available.';
  } else {
    els.responseMleHint.textContent = `Response MLE is ${endpoint.responseMle.toLowerCase()} for this endpoint.`;
  }
}

function renderSelectedEndpoint({ loadPreset = false } = {}) {
  const endpoint = getEndpointById();
  if (!endpoint) return;

  const requiresTokenId = endpoint.pathParameters.includes('tokenId');
  els.tokenIdField.classList.toggle('is-hidden', !requiresTokenId);
  els.tokenId.required = requiresTokenId;
  if (!requiresTokenId) els.tokenId.value = '';

  els.method.value = endpoint.method;
  els.endpointUrl.value = getResolvedUrl(endpoint);
  els.endpointPolicy.innerHTML = [
    `<span class="policy-product">${endpoint.product}</span>`,
    `<span class="policy-chip request-${statusClass(endpoint.requestMle)}">Request MLE: ${endpoint.requestMle}</span>`,
    `<span class="policy-chip response-${statusClass(endpoint.responseMle)}">Response MLE: ${endpoint.responseMle}</span>`
  ].join('');
  els.methodHint.textContent = `Fixed method: ${endpoint.method}. SDK operation: ${endpoint.sdkOperation}.`;
  els.targetUrlHint.textContent = requiresTokenId && !els.tokenId.value.trim()
    ? 'Enter a Token ID above to resolve the final target URL. The server will URL-encode it as one path segment.'
    : `The server will send only to this HTTPS URL on ${config.gateway.runEnvironment}.`;
  els.tokenIdHint.innerHTML = 'Required only for Payment Credentials. Paste the ID returned by Tokenize. It becomes the <code>{tokenId}</code> path segment; it is not added to the JSON request body.';

  if (loadPreset) {
    const preset = config.presets[endpoint.payloadPreset];
    els.payload.value = pretty(structuredClone(preset));
  }
  renderResponseMleAvailability(endpoint);
}

function renderJoseDecryptionStatus() {
  const jose = config?.operationJoseResponse;
  if (!jose) return;

  const privateKey = jose.privateKey || {};
  if (jose.available) {
    els.joseKeyStatus.textContent = 'Private key ready';
    els.joseKeyStatus.className = 'pill jose-key-ready';
    els.joseKeyHint.textContent = `Ready: ${privateKey.path}. The server accepts .pem, .key, .p8, .p12, and .pfx key files.`;
    return;
  }

  els.joseKeyStatus.textContent = 'Private key unavailable';
  els.joseKeyStatus.className = 'pill subtle';
  if (privateKey.configured) {
    els.joseKeyHint.textContent = `Configured path was not found: ${privateKey.path}`;
  } else {
    els.joseKeyHint.textContent = 'Set CYBS_JOSE_RESPONSE_KEYS_DIRECTORY and CYBS_JOSE_RESPONSE_PRIVATE_KEY_FILE_NAME in .env, then place the matching private key in resources/.';
  }
}

function revealJoseDecryptionResult(value) {
  els.joseDecryptionResult.textContent = pretty(value);
  els.joseDecryptionResult.classList.remove('is-hidden');
}

function clearJoseDecryptionResult() {
  els.joseDecryptionResult.textContent = '';
  els.joseDecryptionResult.classList.add('is-hidden');
}

function populateJoseResponseFromTrace(trace) {
  const responseStep = trace?.steps?.find((step) => step.id === '05-response');
  const decryption = responseStep?.detail?.operationJweDecryption;
  if (!decryption?.detected || !decryption.compactJwe) return;

  els.joseResponseInput.value = decryption.compactJwe;
  if (decryption.decrypted) {
    revealJoseDecryptionResult({
      automaticDecryption: true,
      source: decryption.source,
      protectedHeader: decryption.protectedHeader,
      plaintext: decryption.plaintext,
      plaintextJson: decryption.plaintextJson
    });
  }
}

async function decryptJoseResponse() {
  const response = els.joseResponseInput.value.trim();
  els.joseDecryptError.textContent = '';
  clearJoseDecryptionResult();

  if (!response) {
    els.joseDecryptError.textContent = 'Paste a compact JWE or a JSON object with a response field first.';
    els.joseResponseInput.focus();
    return;
  }

  els.decryptJoseButton.disabled = true;
  els.decryptJoseButton.textContent = 'Decrypting…';
  try {
    const apiResponse = await fetch('/api/decrypt-jwe-response', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ response })
    });
    const result = await apiResponse.json();
    if (!result.ok) {
      els.joseDecryptError.textContent = result.error?.message || 'JWE decryption failed.';
      if (result.error?.details) revealJoseDecryptionResult(result.error.details);
      return;
    }
    revealJoseDecryptionResult(result.result);
  } catch (error) {
    els.joseDecryptError.textContent = `Decryption request failed: ${error.message}`;
  } finally {
    els.decryptJoseButton.disabled = false;
    els.decryptJoseButton.textContent = 'Decrypt JWE response';
  }
}

function renderModeStatus() {
  if (!config) return;
  const mode = config.authModes[els.authMode.value];
  const checks = mode.required;
  const details = Object.entries(checks).map(([key, value]) => {
    if (typeof value === 'object') return `${key}: ${value.exists ? 'ready' : value.configured ? 'path not found' : 'not configured'}`;
    return `${key}: ${value ? 'ready' : 'missing'}`;
  }).join(' · ');
  els.modeStatus.textContent = `${mode.ready ? 'Ready' : 'Not ready'} — ${details}`;
  els.modeStatus.className = `mode-status ${mode.ready ? 'status-ready' : 'status-missing'}`;
  renderResponseMleAvailability(getEndpointById());
}

function loadTokenizePreset() {
  els.endpointPicker.value = config.defaults.endpointId;
  els.tokenId.value = '';
  renderSelectedEndpoint({ loadPreset: true });
}

function renderTrace(trace) {
  els.trace.className = 'trace';
  els.trace.innerHTML = '';
  trace.steps.forEach((step) => {
    const fragment = els.stepTemplate.content.cloneNode(true);
    const article = fragment.querySelector('.trace-step');
    article.classList.add(`state-${step.state}`);
    fragment.querySelector('h3').textContent = step.title;
    fragment.querySelector('.step-state').textContent = step.state;
    fragment.querySelector('pre').textContent = step.detail == null ? 'No detail.' : pretty(step.detail);
    els.trace.append(fragment);
  });
  populateJoseResponseFromTrace(trace);
}

async function loadConfig() {
  const response = await fetch('/api/config');
  if (!response.ok) throw new Error(`Configuration request failed (${response.status})`);
  config = await response.json();
  els.environmentPill.textContent = config.runEnvironment;
  els.defaultTargetUrl.textContent = config.defaults.url;
  renderEndpointDirectory();
  els.endpointDirectoryNote.innerHTML = `${config.endpointDirectory.endpoints.length} endpoint paths are bundled for this focused lab. <a href="${config.endpointDirectory.source}" target="_blank" rel="noreferrer">Open the CyberSource MLE policy source</a>. ${config.endpointDirectory.note}`;
  loadTokenizePreset();
  renderModeStatus();
  renderJoseDecryptionStatus();
}

async function run() {
  els.formError.textContent = '';
  const endpoint = getEndpointById();
  if (!endpoint) {
    els.formError.textContent = 'Select an endpoint.';
    return;
  }
  const tokenId = els.tokenId.value.trim();
  if (endpoint.pathParameters.includes('tokenId') && !tokenId) {
    els.formError.textContent = 'Token ID is required for Generate payment credentials (v3).';
    els.tokenId.focus();
    return;
  }

  let payload;
  try {
    payload = JSON.parse(els.payload.value);
  } catch (error) {
    els.formError.textContent = `Payload is not valid JSON: ${error.message}`;
    return;
  }
  if (payload === null || Array.isArray(payload) || typeof payload !== 'object') {
    els.formError.textContent = 'Payload must be a JSON object.';
    return;
  }

  const request = {
    authMode: els.authMode.value,
    endpointId: endpoint.id,
    tokenId,
    responseMleEnabled: els.responseMleEnabled.checked,
    payload
  };

  els.sendButton.disabled = true;
  els.sendButton.textContent = 'Running…';
  els.resultStatus.textContent = 'Executing request';
  els.resultStatus.className = 'pill';
  try {
    const response = await fetch('/api/execute', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(request)
    });
    const result = await response.json();
    if (result.trace) {
      renderTrace(result.trace);
      els.resultStatus.textContent = result.ok ? 'Completed' : 'Completed with error';
      els.resultStatus.className = `pill ${result.ok ? '' : 'subtle'}`;
    } else {
      els.formError.textContent = result.error || 'The server did not return an execution trace.';
      els.resultStatus.textContent = 'Input/configuration error';
      els.resultStatus.className = 'pill subtle';
    }
  } catch (error) {
    els.formError.textContent = `Request failed: ${error.message}`;
    els.resultStatus.textContent = 'Browser/network error';
    els.resultStatus.className = 'pill subtle';
  } finally {
    els.sendButton.disabled = false;
    els.sendButton.textContent = 'Run MLE request';
  }
}

els.authMode.addEventListener('change', renderModeStatus);
els.endpointPicker.addEventListener('change', () => {
  els.tokenId.value = '';
  renderSelectedEndpoint({ loadPreset: true });
});
els.tokenId.addEventListener('input', () => renderSelectedEndpoint({ loadPreset: false }));
els.loadTokenizePreset.addEventListener('click', loadTokenizePreset);
els.decryptJoseButton.addEventListener('click', decryptJoseResponse);
els.sendButton.addEventListener('click', run);
loadConfig().catch((error) => {
  els.formError.textContent = `Unable to load local configuration: ${error.message}`;
});
