'use strict';

const fs = require('fs');
const path = require('path');

const AUTH_MODES = Object.freeze({
  SHARED_SECRET: 'JWT_SHARED_SECRET',
  P12: 'JWT_P12'
});

function asAbsolutePath(value) {
  if (!value || !String(value).trim()) return null;
  return path.resolve(process.cwd(), String(value).trim());
}

function resolveP12Path() {
  const directory = asAbsolutePath(process.env.CYBS_P12_KEYS_DIRECTORY || './resources');
  const fileName = String(process.env.CYBS_P12_FILE_NAME || '').trim();
  return fileName ? path.join(directory, `${fileName}.p12`) : null;
}

function resolveOperationJosePrivateKeyPath() {
  const directory = asAbsolutePath(process.env.CYBS_JOSE_RESPONSE_KEYS_DIRECTORY || './resources');
  const fileName = String(process.env.CYBS_JOSE_RESPONSE_PRIVATE_KEY_FILE_NAME || '').trim();
  if (fileName) return path.resolve(directory, fileName);

  // Keep compatibility with the existing platform Response MLE setting. This
  // lets a merchant deliberately reuse the same key pair for both flows, while
  // the new JOSE-specific variables remain the preferred configuration.
  return asAbsolutePath(process.env.CYBS_RESPONSE_MLE_KEY_PATH);
}

function loadRuntimeConfig() {
  return {
    port: Number(process.env.PORT || 8888),
    demoTrace: String(process.env.DEMO_TRACE || 'true').toLowerCase() === 'true',
    runEnvironment: String(process.env.CYBS_RUN_ENVIRONMENT || 'apitest.cybersource.com').trim(),
    merchantId: String(process.env.CYBS_MERCHANT_ID || '').trim(),
    sharedSecret: {
      keyId: String(process.env.CYBS_MERCHANT_KEY_ID || '').trim(),
      secret: String(process.env.CYBS_MERCHANT_SECRET || '').trim(),
      requestMleCertPath: asAbsolutePath(process.env.CYBS_REQUEST_MLE_CERT_PATH)
    },
    p12: {
      keysDirectory: asAbsolutePath(process.env.CYBS_P12_KEYS_DIRECTORY || './resources'),
      fileName: String(process.env.CYBS_P12_FILE_NAME || '').trim(),
      keyAlias: String(process.env.CYBS_P12_KEY_ALIAS || '').trim(),
      keyPassword: String(process.env.CYBS_P12_KEY_PASSWORD || '').trim(),
      requestMleCertPath: asAbsolutePath(process.env.CYBS_P12_REQUEST_MLE_CERT_PATH),
      requestMleKeyAlias: String(process.env.CYBS_REQUEST_MLE_KEY_ALIAS || 'CyberSource_SJC_US').trim()
    },
    responseMle: {
      privateKeyPath: asAbsolutePath(process.env.CYBS_RESPONSE_MLE_KEY_PATH),
      privateKeyPassword: String(process.env.CYBS_RESPONSE_MLE_KEY_PASSWORD || '').trim(),
      kid: String(process.env.CYBS_RESPONSE_MLE_KID || '').trim()
    },
    operationJoseResponse: {
      keysDirectory: asAbsolutePath(process.env.CYBS_JOSE_RESPONSE_KEYS_DIRECTORY || './resources'),
      privateKeyFileName: String(process.env.CYBS_JOSE_RESPONSE_PRIVATE_KEY_FILE_NAME || '').trim(),
      privateKeyPath: resolveOperationJosePrivateKeyPath(),
      privateKeyPassword: String(
        process.env.CYBS_JOSE_RESPONSE_PRIVATE_KEY_PASSWORD ||
        process.env.CYBS_RESPONSE_MLE_KEY_PASSWORD ||
        ''
      ).trim(),
      usesResponseMleFallback: !String(process.env.CYBS_JOSE_RESPONSE_PRIVATE_KEY_FILE_NAME || '').trim() && Boolean(process.env.CYBS_RESPONSE_MLE_KEY_PATH)
    }
  };
}

function fileStatus(filePath) {
  if (!filePath) return { configured: false, exists: false, path: null };
  return { configured: true, exists: fs.existsSync(filePath), path: filePath };
}

function getPublicConfig() {
  const config = loadRuntimeConfig();
  const p12Path = resolveP12Path();
  return {
    port: config.port,
    demoTrace: config.demoTrace,
    runEnvironment: config.runEnvironment,
    merchantIdConfigured: Boolean(config.merchantId),
    authModes: {
      [AUTH_MODES.SHARED_SECRET]: {
        label: 'JWT Shared Secret (HTTP credentials)',
        ready: Boolean(config.merchantId && config.sharedSecret.keyId && config.sharedSecret.secret && config.sharedSecret.requestMleCertPath && fs.existsSync(config.sharedSecret.requestMleCertPath)),
        required: {
          merchantId: Boolean(config.merchantId),
          merchantKeyId: Boolean(config.sharedSecret.keyId),
          merchantSecret: Boolean(config.sharedSecret.secret),
          requestMleCertificate: fileStatus(config.sharedSecret.requestMleCertPath)
        }
      },
      [AUTH_MODES.P12]: {
        label: 'JWT P12 certificate',
        ready: Boolean(config.merchantId && config.p12.fileName && config.p12.keyAlias && config.p12.keyPassword && p12Path && fs.existsSync(p12Path)),
        required: {
          merchantId: Boolean(config.merchantId),
          p12File: fileStatus(p12Path),
          keyAlias: Boolean(config.p12.keyAlias),
          keyPassword: Boolean(config.p12.keyPassword),
          optionalSeparateRequestMleCertificate: fileStatus(config.p12.requestMleCertPath),
          requestMleKeyAlias: config.p12.requestMleKeyAlias
        }
      }
    },
    responseMle: {
      available: Boolean(config.responseMle.privateKeyPath && fs.existsSync(config.responseMle.privateKeyPath)),
      privateKey: fileStatus(config.responseMle.privateKeyPath),
      kidConfigured: Boolean(config.responseMle.kid)
    },
    operationJoseResponse: {
      available: Boolean(config.operationJoseResponse.privateKeyPath && fs.existsSync(config.operationJoseResponse.privateKeyPath)),
      privateKey: fileStatus(config.operationJoseResponse.privateKeyPath),
      keyFileNameConfigured: Boolean(config.operationJoseResponse.privateKeyFileName),
      passwordConfigured: Boolean(config.operationJoseResponse.privateKeyPassword),
      usesResponseMleFallback: config.operationJoseResponse.usesResponseMleFallback,
      acceptedFileTypes: ['.pem', '.key', '.p8', '.p12', '.pfx']
    }
  };
}

function validateMode(mode) {
  if (!Object.values(AUTH_MODES).includes(mode)) {
    throw new Error(`Unsupported authentication mode: ${mode}`);
  }
}

function buildMerchantConfig({ authMode, responseMleEnabled }) {
  validateMode(authMode);
  const config = loadRuntimeConfig();
  if (!config.merchantId) throw new Error('CYBS_MERCHANT_ID is required.');

  const base = {
    authenticationType: 'jwt',
    merchantID: config.merchantId,
    runEnvironment: config.runEnvironment,
    // The generic educational transport encrypts explicitly before callApi().
    // Keep this on to make the intended MLE configuration visible and reusable
    // when switching to a generated SDK endpoint such as PaymentsApi.createPayment().
    enableRequestMLEForOptionalApisGlobally: true,
    enableResponseMleGlobally: Boolean(responseMleEnabled),
    // Avoid SDK file logging. This demo returns an in-memory trace to the browser.
    logConfiguration: { enableLog: false },
    maxIdleSockets: 20,
    freeSocketTimeout: 10000
  };

  const applyResponseMleConfig = (target) => {
    if (!responseMleEnabled) return target;
    if (!config.responseMle.privateKeyPath || !fs.existsSync(config.responseMle.privateKeyPath)) {
      throw new Error('Response MLE was enabled but CYBS_RESPONSE_MLE_KEY_PATH is missing or unreadable.');
    }
    target.responseMlePrivateKeyFilePath = config.responseMle.privateKeyPath;
    if (config.responseMle.privateKeyPassword) {
      target.responseMlePrivateKeyFilePassword = config.responseMle.privateKeyPassword;
    }
    if (config.responseMle.kid) {
      target.responseMleKID = config.responseMle.kid;
    }
    return target;
  };

  if (authMode === AUTH_MODES.SHARED_SECRET) {
    if (!config.sharedSecret.keyId || !config.sharedSecret.secret) {
      throw new Error('JWT Shared Secret mode requires CYBS_MERCHANT_KEY_ID and CYBS_MERCHANT_SECRET.');
    }
    if (!config.sharedSecret.requestMleCertPath || !fs.existsSync(config.sharedSecret.requestMleCertPath)) {
      throw new Error('JWT Shared Secret mode requires an existing CYBS_REQUEST_MLE_CERT_PATH for request MLE.');
    }

    return applyResponseMleConfig({
      ...base,
      jwtKeyType: 'SHARED_SECRET',
      merchantKeyId: config.sharedSecret.keyId,
      merchantsecretKey: config.sharedSecret.secret,
      mleForRequestPublicCertPath: config.sharedSecret.requestMleCertPath
    });
  }

  const p12Path = resolveP12Path();
  if (!config.p12.fileName || !config.p12.keyAlias || !config.p12.keyPassword) {
    throw new Error('JWT P12 mode requires CYBS_P12_FILE_NAME, CYBS_P12_KEY_ALIAS, and CYBS_P12_KEY_PASSWORD.');
  }
  if (!p12Path || !fs.existsSync(p12Path)) {
    throw new Error(`JWT P12 file was not found: ${p12Path || '(not configured)'}`);
  }

  const p12Config = {
    ...base,
    keyAlias: config.p12.keyAlias,
    keyPass: config.p12.keyPassword,
    keyFileName: config.p12.fileName,
    keysDirectory: config.p12.keysDirectory,
    // The published SDK documentation spells this requestMleKeyAlias; the 0.0.80
    // implementation reads requestmleKeyAlias. Supplying the same value under both
    // names makes this demo resilient to that compatibility difference.
    requestMleKeyAlias: config.p12.requestMleKeyAlias,
    requestmleKeyAlias: config.p12.requestMleKeyAlias
  };

  if (config.p12.requestMleCertPath) {
    if (!fs.existsSync(config.p12.requestMleCertPath)) {
      throw new Error(`CYBS_P12_REQUEST_MLE_CERT_PATH does not exist: ${config.p12.requestMleCertPath}`);
    }
    p12Config.mleForRequestPublicCertPath = config.p12.requestMleCertPath;
  }

  return applyResponseMleConfig(p12Config);
}

module.exports = {
  AUTH_MODES,
  buildMerchantConfig,
  getPublicConfig,
  loadRuntimeConfig
};
