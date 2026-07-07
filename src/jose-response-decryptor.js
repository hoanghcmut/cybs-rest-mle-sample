'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

// Reuse the SDK's JWE decryption implementation so the demo follows the same
// RSA-OAEP-256 / AES-GCM constraints used by the CyberSource client library.
const SdkJweUtility = require('cybersource-rest-client/src/authentication/util/JWEUtility');
const SdkUtility = require('cybersource-rest-client/src/authentication/util/Utility');
const { loadRuntimeConfig } = require('./config');
const { decodeCompactJweHeader, safeJsonParse } = require('./trace-utils');

const MAX_COMPACT_JWE_BYTES = 512 * 1024;
const SUPPORTED_KEY_FILE_EXTENSIONS = new Set(['.pem', '.key', '.p8', '.p12', '.pfx']);

class JoseResponseDecryptionError extends Error {
  constructor(message, details = null) {
    super(message);
    this.name = 'JoseResponseDecryptionError';
    this.details = details;
  }
}

function asString(value) {
  if (Buffer.isBuffer(value)) return value.toString('utf8');
  return typeof value === 'string' ? value : null;
}

function hasCompactJweShape(value) {
  if (typeof value !== 'string') return false;
  const parts = value.trim().split('.');
  return parts.length === 5 && parts.every((part) => /^[A-Za-z0-9_-]+$/.test(part));
}

function assertCompactJwe(value) {
  const compactJwe = String(value || '').trim();
  if (!compactJwe) {
    throw new JoseResponseDecryptionError('A response JWE is required. Paste the compact JWE itself or a JSON object containing a response field.');
  }
  if (Buffer.byteLength(compactJwe, 'utf8') > MAX_COMPACT_JWE_BYTES) {
    throw new JoseResponseDecryptionError(`The compact JWE exceeds the ${MAX_COMPACT_JWE_BYTES} byte local-demo limit.`);
  }
  if (!hasCompactJweShape(compactJwe)) {
    throw new JoseResponseDecryptionError('The supplied value is not a compact JWE with five base64url segments.');
  }

  let protectedHeader;
  try {
    protectedHeader = decodeCompactJweHeader(compactJwe);
  } catch (error) {
    throw new JoseResponseDecryptionError(`The compact JWE protected header cannot be decoded: ${error.message}`);
  }
  if (!protectedHeader || typeof protectedHeader !== 'object') {
    throw new JoseResponseDecryptionError('The compact JWE protected header is missing or invalid.');
  }

  return { compactJwe, protectedHeader };
}

/**
 * Accepts either a raw compact JWE or an envelope like:
 *   { "response": "<compact JWE>" }
 * The latter matches the response shape shown in the demo walkthrough.
 */
function extractCompactJwe(input) {
  const visit = (value, source) => {
    const stringValue = asString(value);
    if (stringValue !== null) {
      const trimmed = stringValue.trim();
      if (hasCompactJweShape(trimmed)) {
        const parsed = assertCompactJwe(trimmed);
        return { ...parsed, source };
      }
      if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
        try {
          return visit(JSON.parse(trimmed), source);
        } catch (error) {
          throw new JoseResponseDecryptionError(`The supplied JSON response cannot be parsed: ${error.message}`);
        }
      }
      throw new JoseResponseDecryptionError('No compact JWE was found in the supplied response payload.');
    }

    if (!value || typeof value !== 'object' || Array.isArray(value)) {
      throw new JoseResponseDecryptionError('Response payload must be a compact JWE string or an object containing one.');
    }

    // Keep this intentionally narrow. The demo supports the documented response
    // envelope and common SDK transport containers without recursively scanning
    // unrelated business JSON for arbitrary strings.
    for (const field of ['response', 'encryptedResponse', 'jwe', 'data', 'body']) {
      if (Object.prototype.hasOwnProperty.call(value, field)) {
        return visit(value[field], `${source}.${field}`);
      }
    }

    throw new JoseResponseDecryptionError('No response, encryptedResponse, jwe, data, or body field contains a compact JWE.');
  };

  return visit(input, 'response');
}

function getOperationJoseKeyConfig() {
  const config = loadRuntimeConfig();
  return config.operationJoseResponse;
}

function loadPrivateKeyFromConfiguredFile(keyConfig) {
  if (!keyConfig?.privateKeyPath || !fs.existsSync(keyConfig.privateKeyPath)) {
    throw new JoseResponseDecryptionError('The operation-response JWE private key is not configured or the file cannot be found.', {
      privateKeyPath: keyConfig?.privateKeyPath || null
    });
  }

  const extension = path.extname(keyConfig.privateKeyPath).toLowerCase();
  if (!SUPPORTED_KEY_FILE_EXTENSIONS.has(extension)) {
    throw new JoseResponseDecryptionError(`Unsupported private-key file extension: ${extension || '(none)'}. Use .pem, .key, .p8, .p12, or .pfx.`);
  }

  const quietLogger = {
    debug() {},
    info() {},
    warn() {},
    error() {}
  };

  try {
    if (extension === '.p12' || extension === '.pfx') {
      // The SDK helper returns PEM after extracting the RSA private key from P12/PFX.
      return SdkUtility.readPrivateKeyFromP12(
        keyConfig.privateKeyPath,
        keyConfig.privateKeyPassword || undefined,
        quietLogger
      );
    }

    const pem = fs.readFileSync(keyConfig.privateKeyPath, 'utf8');
    const keyObject = crypto.createPrivateKey({
      key: pem,
      format: 'pem',
      passphrase: keyConfig.privateKeyPassword || undefined
    });
    return keyObject.export({ type: 'pkcs8', format: 'pem' });
  } catch (error) {
    throw new JoseResponseDecryptionError(`Unable to load the operation-response JWE private key: ${error.message}`);
  }
}

function makeDecryptionSummary({ source, compactJwe, protectedHeader, plaintext }) {
  const parsed = safeJsonParse(plaintext);
  return {
    detected: true,
    source,
    compactJwe,
    protectedHeader,
    algorithms: {
      keyManagement: protectedHeader.alg || null,
      contentEncryption: protectedHeader.enc || null
    },
    plaintext,
    plaintextJson: typeof parsed === 'string' ? null : parsed
  };
}

async function decryptOperationJoseResponse(responsePayload) {
  const extracted = extractCompactJwe(responsePayload);
  const keyConfig = getOperationJoseKeyConfig();
  const privateKeyPem = loadPrivateKeyFromConfiguredFile(keyConfig);

  try {
    const plaintext = await SdkJweUtility.decryptJWEUsingPrivateKey(privateKeyPem, extracted.compactJwe);
    return makeDecryptionSummary({ ...extracted, plaintext });
  } catch (error) {
    throw new JoseResponseDecryptionError(`JWE decryption failed: ${error.message}`, {
      source: extracted.source,
      protectedHeader: extracted.protectedHeader
    });
  }
}

async function inspectAndDecryptOperationJoseResponse(responsePayload) {
  let extracted;
  try {
    extracted = extractCompactJwe(responsePayload);
  } catch (error) {
    if (error instanceof JoseResponseDecryptionError && /No compact JWE|No response, encryptedResponse|Response payload must/.test(error.message)) {
      return {
        detected: false,
        attempted: false,
        reason: error.message
      };
    }
    return {
      detected: false,
      attempted: false,
      reason: error.message || String(error)
    };
  }

  const keyConfig = getOperationJoseKeyConfig();
  if (!keyConfig?.privateKeyPath || !fs.existsSync(keyConfig.privateKeyPath)) {
    return {
      detected: true,
      attempted: false,
      source: extracted.source,
      compactJwe: extracted.compactJwe,
      protectedHeader: extracted.protectedHeader,
      reason: 'A compact JWE was received, but CYBS_JOSE_RESPONSE_PRIVATE_KEY_FILE_NAME (or fallback CYBS_RESPONSE_MLE_KEY_PATH) is not configured or the file does not exist.'
    };
  }

  try {
    const result = await decryptOperationJoseResponse(responsePayload);
    return {
      ...result,
      attempted: true,
      decrypted: true
    };
  } catch (error) {
    return {
      detected: true,
      attempted: true,
      decrypted: false,
      source: extracted.source,
      compactJwe: extracted.compactJwe,
      protectedHeader: extracted.protectedHeader,
      error: {
        name: error.name || 'Error',
        message: error.message || String(error),
        details: error.details || null
      }
    };
  }
}

module.exports = {
  JoseResponseDecryptionError,
  MAX_COMPACT_JWE_BYTES,
  decryptOperationJoseResponse,
  extractCompactJwe,
  inspectAndDecryptOperationJoseResponse
};
