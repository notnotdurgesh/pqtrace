# `@pqtrace/jwt-bridge`

Drop-in dual-signing **RFC 9964 (`ML-DSA-65` + `ES384`)** JWT bridge for TypeScript and Node.js with overlapping JWKS key rotation, strict algorithm-confusion shields, and private-key export sanitization.

Part of the [`pqtrace`](https://github.com/notnotdurgesh/pqtrace) Runtime Post-Quantum Cryptographic Observability & Migration suite.

## Features

- **RFC 9964 Post-Quantum JWTs**: Issues and verifies `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87` JWTs using `kty: "AKP"`, 32-byte FIPS 204 seeds in `"priv"`, and RFC 7638 JWK thumbprints (`{"alg","kty","pub"}`).
- **Zero-Downtime Dual-Signing**: Emits both a post-quantum (`ML-DSA-65`) token and a classical (`ES256`/`ES384`/`ES512`) token so legacy OIDC/JWT verifiers continue working during migration.
- **Overlapping JWKS Rotation**: `rotateKeys()` transitions `active -> retiring` and `next -> active` while keeping retiring keys published in `/.well-known/jwks.json`.
- **Algorithm-Confusion Shield**: `verifyJwtStrict()` rejects `"alg": "none"`, missing `kid`, and symmetric `HS*` tokens against public JWKS keys, and enforces strict `kid -> kty <-> alg` binding.
- **Public JWKS Sanitizer**: `sanitizePublicJwk()` and `exportPublicJwks()` strip `"priv"`, `"d"`, `"p"`, `"q"`, `"dp"`, `"dq"`, `"qi"`, `"oth"`, and `"k"` before JWKS publication.

## Installation

```bash
npm install @pqtrace/jwt-bridge
```

## Quickstart

```ts
import {
  DualKeyManager,
  verifyJwtStrict,
  computeJwkThumbprint,
} from "@pqtrace/jwt-bridge";

// 1. Initialize overlapping active + next keys for both ML-DSA-65 and ES384
const manager = new DualKeyManager({
  pqAlg: "ML-DSA-65",
  classicalAlg: "ES384",
});

// 2. Serve sanitized public JWKS at /.well-known/jwks.json (never exposes priv/d)
const jwks = manager.exportPublicJwks();

// 3. Issue dual tokens during your migration window
const { pqToken, classicalToken } = manager.issueDualTokens({
  sub: "user_123",
  scope: "read:cbom",
});

// 4. Verify strictly against JWKS (blocks alg=none, HS* confusion, kid/kty mismatch)
const verifiedPq = verifyJwtStrict(pqToken, jwks);
const verifiedEc = verifyJwtStrict(classicalToken, jwks);

// 5. Rotate keys without invalidating in-flight tokens
manager.rotateKeys();
const rotatedJwks = manager.exportPublicJwks();
verifyJwtStrict(pqToken, rotatedJwks); // still valid via retiring key
```

## API Reference

- `new DualKeyManager(options?: { pqAlg?: MlDsaAlg; classicalAlg?: ClassicalEcAlg })`
  - `exportPublicJwks(includeNext = true): JwksDocument`
  - `signMlDsaJwt(claims: Record<string, unknown>): string`
  - `signClassicalJwt(claims: Record<string, unknown>): string`
  - `issueDualTokens(claims: Record<string, unknown>): { pqToken: string; classicalToken: string }`
  - `rotateKeys(): void`
- `verifyJwtStrict(token: string, jwks: JwksDocument, allowedAlgs?: SupportedAlg[]): VerifiedJwt`
- `sanitizePublicJwk(jwk: PrivateJwk | PublicJwk): PublicJwk`
- `computeJwkThumbprint(jwk: PublicJwk): string`
- `b64uEncode(bytes: Uint8Array | Buffer): string` / `b64uDecode(str: string): Buffer`
- `JwtBridgeError` (typed `.code`: `ERR_ALG_NONE`, `ERR_ALG_CONFUSION`, `ERR_ALG_NOT_ALLOWED`, `ERR_MISSING_KID`, `ERR_UNKNOWN_KID`, `ERR_INVALID_SIGNATURE`, `ERR_MALFORMED_JWT`, `ERR_INVALID_JWK`, `ERR_NO_ACTIVE_KEY`)

## Security Notes

- Always verify tokens with `verifyJwtStrict()` and an explicit `allowedAlgs` allowlist when migrating verifiers to ML-DSA-only mode.
- Never serialize `PrivateJwk` objects directly; always publish through `exportPublicJwks()` or `sanitizePublicJwk()`.
- See the [Security Policy](https://github.com/notnotdurgesh/pqtrace/blob/main/SECURITY.md) to report vulnerabilities (`durgesh.coco@gmail.com`).

## License

Dual-licensed under `MIT OR Apache-2.0`.
