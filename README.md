# CyberSource REST + MLE Token Management learning demo

A local Node.js UI that uses the official [`cybersource-rest-client`](https://github.com/CyberSource/cybersource-rest-client-node) SDK to expose the request lifecycle for **exactly two** Token Management APIs:

1. `POST https://apitest.cybersource.com/tms/v2/tokenize`
2. `POST https://apitest.cybersource.com/tms/v3/tokens/{tokenId}/payment-credentials`

The two endpoint policies are a checked-in snapshot of CyberSource’s [Platform Integration / MLE-supported endpoints](https://developer.cybersource.com/products/authentication.html):

| Endpoint | Request MLE | Platform Response MLE |
|---|---:|---:|
| `/tms/v2/tokenize` | Mandatory | Not enabled |
| `/tms/v3/tokens/{tokenId}/payment-credentials` | Optional | Not enabled |

The server accepts no custom URL or HTTP method. It resolves the selected endpoint from this two-entry directory, uses the configured gateway hostname, and constructs the payment-credentials URL only after validating and URL-encoding the supplied `tokenId`.

```text
plain JSON
  → compact JWE (encryptedRequest)
  → JWT v2 (digest of the exact encrypted HTTP body)
  → Authorization: Bearer <JWT>
  → CyberSource REST API
  → application/jose response JWE (Payment Credentials v3)
  → local Node.js decryption with the configured response private key
```

## Default API and payload

The default operation is Tokenize:

```text
POST https://apitest.cybersource.com/tms/v2/tokenize
```

`src/tokenize-preset.js` has the full `TOKEN_CREATE` payload supplied for the demo. The UI loads it by default and has a **Load tokenize preset** button.

## Payment Credentials v3

Choose **Generate payment credentials (v3)** to switch to:

```text
POST https://apitest.cybersource.com/tms/v3/tokens/{tokenId}/payment-credentials
```

The UI then shows a required **Token ID** field. Paste the token identifier returned by your prior Tokenize call. It is put into the URL path as an encoded `tokenId` segment and is **not** copied into the JSON body.

The default editable body is:

```json
{
  "paymentCredentialType": "CRYPTOGRAM",
  "transactionType": "ECOM",
  "clientCorrelationId": "PC-DEMO-001"
}
```

The SDK’s `NetworkTokensApi.postTokenPaymentCredentialsV3` method documents this API as `POST /tms/v3/tokens/{tokenId}/payment-credentials`; its request model accepts optional `paymentCredentialType`, `transactionType`, `clientCorrelationId`, order, merchant, device, and authenticated-identity fields. This demo uses a generic SDK call to expose the exact MLE/JWT trace, while keeping the operation metadata aligned with that generated SDK method.

The MLE matrix marks **platform Response MLE** as “Not enabled” for this endpoint. The endpoint’s API response is nevertheless `application/jose`, an operation-specific JWE payment-credentials response. It is different from a platform MLE `encryptedResponse` envelope, so the platform Response MLE checkbox remains disabled for both demo operations.

## Decrypting the `application/jose` response

The UI has a separate **Decrypt a Payment Credentials response** card. It accepts either:

```text
<raw compact JWE with five dot-separated segments>
```

or the documented envelope shape:

```json
{
  "response": "<compact JWE>"
}
```

When a Payment Credentials request returns a compact JWE, the execution trace automatically detects it and tries to decrypt it. It also populates the manual decryption field so you can re-run the step independently.

### Configure the response private key

This is a separate capability from platform Response MLE. Configure it with a directory + file name, mirroring the P12 configuration style:

```dotenv
CYBS_JOSE_RESPONSE_KEYS_DIRECTORY=./resources
CYBS_JOSE_RESPONSE_PRIVATE_KEY_FILE_NAME=response-mle-private.pem
CYBS_JOSE_RESPONSE_PRIVATE_KEY_PASSWORD=
```

Put the private key here:

```text
resources/response-mle-private.pem
```

Supported private-key file types are `.pem`, `.key`, `.p8`, `.p12`, and `.pfx`. The file name must include its extension. Set `CYBS_JOSE_RESPONSE_PRIVATE_KEY_PASSWORD` only for encrypted PEM or password-protected P12/PFX files.

For the recommended OpenSSL key pair used in this lab, run this in Windows Command Prompt, PowerShell, or Git Bash:

```text
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out response-mle-private.pem
openssl pkey -in response-mle-private.pem -pubout -out response-mle-public.pem
```

Keep `response-mle-private.pem` only on the local backend. Upload/register **only** the matching public key or certificate with CyberSource. The JWE header’s `kid` identifies which registered public key CyberSource used; decryption succeeds only when the local private key is the matching pair.

For compatibility, if the JOSE-specific file name is left blank, the demo can fall back to the existing `CYBS_RESPONSE_MLE_KEY_PATH` setting. The JOSE-specific variables are preferred because they make it explicit that this is an endpoint-level `application/jose` response, not the platform `encryptedResponse` flow.

## JWT modes

Only JWT modes that support MLE are exposed:

1. **JWT Shared Secret (HTTP credentials)** — sets `authenticationType: 'jwt'` and `jwtKeyType: 'SHARED_SECRET'`; it uses `merchantKeyId` and `merchantsecretKey`, but is not legacy `http_signature` authentication.
2. **JWT P12 certificate** — signs JWTs using the merchant signing key in a `.p12` file.

## Install and run

```bash
npm install
copy .env.example .env
npm start
```

On macOS/Linux:

```bash
npm install
cp .env.example .env
npm start
```

Open `http://localhost:8888`.

## Environment setup

### JWT Shared Secret

```dotenv
CYBS_RUN_ENVIRONMENT=apitest.cybersource.com
CYBS_MERCHANT_ID=your_merchant_id
CYBS_MERCHANT_KEY_ID=your_key_id
CYBS_MERCHANT_SECRET=your_base64_shared_secret
CYBS_REQUEST_MLE_CERT_PATH=./resources/cybs-request-mle-cert.pem
```

### JWT P12

```dotenv
CYBS_RUN_ENVIRONMENT=apitest.cybersource.com
CYBS_MERCHANT_ID=your_merchant_id
CYBS_P12_KEYS_DIRECTORY=./resources
CYBS_P12_FILE_NAME=your_merchant_key
CYBS_P12_KEY_ALIAS=your_sdk_p12_lookup_alias
CYBS_P12_KEY_PASSWORD=your_key_password
CYBS_REQUEST_MLE_KEY_ALIAS=CyberSource_SJC_US
```

`CYBS_P12_FILE_NAME` excludes `.p12`; the SDK appends it. `CYBS_P12_KEY_ALIAS` is an SDK lookup value and is not necessarily the JWT `kid` seen in the signed token.

For P12 mode with a separate Request MLE public certificate:

```dotenv
CYBS_P12_REQUEST_MLE_CERT_PATH=./resources/cybs-request-mle-cert.pem
```

## Trace stages

1. Merchant configuration and the selected endpoint’s MLE policy.
2. Plain JSON encrypted into an `encryptedRequest` compact JWE envelope.
3. JWT header and claims, including SHA-256/Base64 digest of the exact encrypted HTTP body.
4. SDK HTTP target, method, and gateway result.
5. Response handling, including automatic decryption of an operation-specific `application/jose` compact JWE when the response private key is configured.

The critical signing order is:

```text
serialize plain JSON
→ encrypt to compact JWE
→ wrap in { "encryptedRequest": "..." }
→ calculate JWT digest from that exact HTTP body
→ sign JWT
→ send Authorization: Bearer <JWT>
```

## Tests

```bash
npm test
```

The test suite includes a local RSA key-pair test that verifies decryption from both a raw compact JWE and a `{ "response": "..." }` response envelope. It also verifies password-protected PKCS#8 PEM loading.

## Operating notes

- Use sandbox credentials and test data only.
- Do not expose this UI beyond localhost.
- Do not commit `.env`, shared secrets, P12 files, private keys, or MLE certificates.
- The browser never receives private keys, P12 passwords, shared secrets, or certificate file contents.
- Trace output and decrypted response payloads are intentionally unredacted for this local learning use case only; they are not production-safe.
