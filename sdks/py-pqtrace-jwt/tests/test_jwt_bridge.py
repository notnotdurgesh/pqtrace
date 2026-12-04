import json
import pytest

from pqtrace_jwt import (
    DualKeyManager,
    JwtBridgeError,
    b64u_encode,
    compute_jwk_thumbprint,
    sanitize_public_jwk,
    verify_jwt_strict,
)


def test_dual_mldsa65_and_es384_tokens_with_rotation() -> None:
    mgr = DualKeyManager(pq_alg="ML-DSA-65", classical_alg="ES384")
    jwks1 = mgr.export_public_jwks()

    akp = next(k for k in jwks1["keys"] if k["kty"] == "AKP")
    assert akp["alg"] == "ML-DSA-65"
    assert "priv" not in akp
    assert len(compute_jwk_thumbprint(akp)) > 20

    pq_tok, ec_tok = mgr.issue_dual_tokens({"sub": "user_42", "scope": "read:cbom"})

    h_pq, p_pq = verify_jwt_strict(pq_tok, jwks1)
    assert h_pq["alg"] == "ML-DSA-65"
    assert p_pq["sub"] == "user_42"

    h_ec, p_ec = verify_jwt_strict(ec_tok, jwks1)
    assert h_ec["alg"] == "ES384"
    assert p_ec["sub"] == "user_42"

    # Overlapping key rotation preserves verification for retiring keys
    mgr.rotate_keys()
    jwks2 = mgr.export_public_jwks()
    assert verify_jwt_strict(pq_tok, jwks2)[1]["sub"] == "user_42"
    assert verify_jwt_strict(ec_tok, jwks2)[1]["sub"] == "user_42"


def test_alg_confusion_and_none_attacks_blocked() -> None:
    mgr = DualKeyManager()
    jwks = mgr.export_public_jwks()
    akp_kid = next(k["kid"] for k in jwks["keys"] if k["kty"] == "AKP")
    ec_kid = next(k["kid"] for k in jwks["keys"] if k["kty"] == "EC")
    payload = b64u_encode(json.dumps({"sub": "mallory"}).encode())

    none_tok = f"{b64u_encode(json.dumps({'alg': 'none', 'kid': akp_kid}).encode())}.{payload}."
    with pytest.raises(JwtBridgeError):
        verify_jwt_strict(none_tok, jwks)

    hs_tok = f"{b64u_encode(json.dumps({'alg': 'HS256', 'kid': akp_kid}).encode())}.{payload}.ZmFrZQ"
    with pytest.raises(JwtBridgeError, match="Symmetric algorithm HS256 rejected"):
        verify_jwt_strict(hs_tok, jwks)

    mismatch_tok = f"{b64u_encode(json.dumps({'alg': 'ML-DSA-65', 'kid': ec_kid}).encode())}.{payload}.ZmFrZQ"
    with pytest.raises(JwtBridgeError, match="Key type/algorithm mismatch"):
        verify_jwt_strict(mismatch_tok, jwks)


def test_sanitizer_strips_private_material() -> None:
    sanitized = sanitize_public_jwk(
        {
            "kty": "AKP",
            "kid": "k1",
            "alg": "ML-DSA-65",
            "pub": b64u_encode(b"\x01" * 1952),
            "priv": b64u_encode(b"\x02" * 32),
            "d": "leak",
            "p": "leak",
        }
    )
    assert "priv" not in sanitized
    assert "d" not in sanitized
    assert "p" not in sanitized
