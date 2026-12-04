# `pqtrace-jwt`

Drop-in dual-signing **RFC 9964 (`ML-DSA-65` + `ES384`)** JWT bridge for Python with overlapping JWKS key rotation, strict algorithm-confusion shields, and private-key export sanitization.

Part of the [`pqtrace`](https://github.com/notnotdurgesh/pqtrace) Runtime Post-Quantum Cryptographic Observability & Migration suite.

## Features

- **RFC 9964 Post-Quantum JWTs**: Issues and verifies `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87` JWTs via `cryptography>=48.0.0` (`cryptography.hazmat.primitives.asymmetric.mldsa`) using `kty: "AKP"`, 32-byte FIPS 204 seeds in `"priv"`, and RFC 7638 JWK thumbprints (`{"alg","kty","pub"}`).
- **Zero-Downtime Dual-Signing**: Issues both a post-quantum (`ML-DSA-65`) token and a classical (`ES256`/`ES384`/`ES512`) token so legacy OIDC/JWT verifiers continue working during migration.
- **Overlapping JWKS Rotation**: `rotate_keys()` moves `active -> retiring` and `next -> active` while keeping retiring keys available in `export_public_jwks()`.
- **Algorithm-Confusion Shield**: `verify_jwt_strict()` rejects `"alg": "none"`, missing `kid`, and symmetric `HS*` tokens against public JWKS keys, and enforces strict `kid -> kty <-> alg` binding.
- **Public JWKS Sanitizer**: `sanitize_public_jwk()` and `export_public_jwks()` strip `"priv"`, `"d"`, `"p"`, `"q"`, `"dp"`, `"dq"`, `"qi"`, `"oth"`, and `"k"` before JWKS publication.

## Installation

```bash
pip install pqtrace-jwt
```

Requires Python `>=3.10` and `cryptography>=48.0.0`.

## Quickstart

```python
from pqtrace_jwt import DualKeyManager, verify_jwt_strict

# 1. Initialize overlapping active + next keys for ML-DSA-65 and ES384
manager = DualKeyManager(pq_alg="ML-DSA-65", classical_alg="ES384")

# 2. Serve sanitized public JWKS at /.well-known/jwks.json (never exposes priv/d)
jwks = manager.export_public_jwks()

# 3. Issue dual tokens during your migration window
pq_token, classical_token = manager.issue_dual_tokens({
    "sub": "user_42",
    "scope": "read:cbom",
})

# 4. Verify strictly against JWKS (blocks alg=none, HS* confusion, kid/kty mismatch)
pq_header, pq_payload = verify_jwt_strict(pq_token, jwks)
ec_header, ec_payload = verify_jwt_strict(classical_token, jwks)

# 5. Rotate keys without invalidating in-flight tokens
manager.rotate_keys()
rotated_jwks = manager.export_public_jwks()
verify_jwt_strict(pq_token, rotated_jwks)  # still valid via retiring key
```

## API Reference

- `DualKeyManager(pq_alg: str = "ML-DSA-65", classical_alg: str = "ES384")`
  - `export_public_jwks(include_next: bool = True) -> dict`
  - `sign_mldsa_jwt(claims: dict) -> str`
  - `sign_classical_jwt(claims: dict) -> str`
  - `issue_dual_tokens(claims: dict) -> tuple[str, str]`
  - `rotate_keys() -> None`
- `verify_jwt_strict(token: str, jwks: dict, allowed_algs=(...)) -> tuple[dict, dict]`
- `sanitize_public_jwk(jwk: dict) -> dict`
- `compute_jwk_thumbprint(jwk: dict) -> str`
- `b64u_encode(data: bytes) -> str` / `b64u_decode(text: str) -> bytes`
- `JwtBridgeError(code, message)` (`ERR_ALG_NONE`, `ERR_ALG_CONFUSION`, `ERR_ALG_NOT_ALLOWED`, `ERR_MISSING_KID`, `ERR_UNKNOWN_KID`, `ERR_INVALID_SIGNATURE`, `ERR_MALFORMED_JWT`, `ERR_INVALID_JWK`, `ERR_NO_ACTIVE_KEY`)

## Security Notes

- Always verify tokens with `verify_jwt_strict()` and pass a restricted `allowed_algs` iterable once legacy verifiers have upgraded to ML-DSA.
- Never publish internal JWK dicts directly; always export through `export_public_jwks()` or `sanitize_public_jwk()`.
- See the [Security Policy](https://github.com/notnotdurgesh/pqtrace/blob/main/SECURITY.md) to report vulnerabilities (`durgesh.coco@gmail.com`).

## License

Dual-licensed under `MIT OR Apache-2.0`.
