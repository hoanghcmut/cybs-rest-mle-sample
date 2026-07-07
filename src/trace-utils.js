'use strict';

const crypto = require('crypto');

function safeJsonParse(value) {
  if (typeof value !== 'string') return value;
  try { return JSON.parse(value); } catch { return value; }
}

function decodeBase64UrlJson(segment) {
  if (!segment) return null;
  return JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'));
}

function decodeCompactJwt(token) {
  if (!token || typeof token !== 'string') return null;
  const clean = token.replace(/^Bearer\s+/i, '');
  const [header, payload] = clean.split('.');
  if (!header || !payload) return null;
  return { header: decodeBase64UrlJson(header), payload: decodeBase64UrlJson(payload) };
}

function decodeCompactJweHeader(token) {
  if (!token || typeof token !== 'string') return null;
  const [protectedHeader] = token.split('.');
  return decodeBase64UrlJson(protectedHeader);
}

function sha256Base64(value) {
  return crypto.createHash('sha256').update(String(value), 'utf8').digest('base64');
}

function nowIso() {
  return new Date().toISOString();
}

function serializeError(error) {
  if (!error) return null;
  return {
    name: error.name || 'Error',
    message: error.message || String(error),
    code: error.code || null,
    status: error.status || error.statusCode || error.response?.status || null,
    body: error.response?.body || error.response?.data || error.body || null
  };
}

module.exports = {
  decodeCompactJweHeader,
  decodeCompactJwt,
  nowIso,
  safeJsonParse,
  serializeError,
  sha256Base64
};
