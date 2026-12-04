"""pqtrace-jwt: Drop-in RFC 9964 dual-signing JWT bridge for Python."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

SENSITIVE_JWK_FIELDS = frozenset({"priv", "d", "p", "q", "dp", "dq", "qi", "oth", "k"})

_MLDSA_MAP = {
    "ML-DSA-44": (mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey),
    "ML-DSA-65": (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey),
    "ML-DSA-87": (mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey),
}

_EC_MAP = {
    "ES256": (ec.SECP256R1(), "P-256", hashes.SHA256(), 32),
    "ES384": (ec.SECP384R1(), "P-384", hashes.SHA384(), 48),
    "ES512": (ec.SECP521R1(), "P-521", hashes.SHA512(), 66),
}


class JwtBridgeError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad)


def compute_jwk_thumbprint(jwk: Dict[str, Any]) -> str:
    """Computes RFC 7638 JWK Thumbprint (including RFC 9964 AKP: alg, kty, pub)."""
    kty = jwk.get("kty")
    if kty == "AKP":
        canonical = {"alg": jwk["alg"], "kty": "AKP", "pub": jwk["pub"]}
    elif kty == "EC":
        canonical = {"crv": jwk["crv"], "kty": "EC", "x": jwk["x"], "y": jwk["y"]}
    elif kty == "RSA":
        canonical = {"e": jwk["e"], "kty": "RSA", "n": jwk["n"]}
    else:
        raise JwtBridgeError("ERR_INVALID_JWK", f"Unsupported kty: {kty}")

    encoded = json.dumps(canonical, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return b64u_encode(hashlib.sha256(encoded).digest())


def sanitize_public_jwk(jwk: Dict[str, Any]) -> Dict[str, Any]:
    """Strips private key material (priv, d, CRT params) before JWKS publication."""
    cleaned = {k: v for k, v in jwk.items() if k not in SENSITIVE_JWK_FIELDS}
    kty = cleaned.get("kty")
    if kty == "AKP":
        return {
            "kty": "AKP",
            "kid": str(cleaned["kid"]),
            "use": "sig",
            "alg": str(cleaned["alg"]),
            "pub": str(cleaned["pub"]),
        }
    if kty == "EC":
        out = {
            "kty": "EC",
            "kid": str(cleaned["kid"]),
            "use": "sig",
            "crv": str(cleaned["crv"]),
            "x": str(cleaned["x"]),
            "y": str(cleaned["y"]),
        }
        if "alg" in cleaned and cleaned["alg"]:
            out["alg"] = str(cleaned["alg"])
        return out
    return cleaned


@dataclass
class _KeySlot:
    state: str  # "active" | "next" | "retiring"
    private_jwk: Dict[str, Any]
    public_jwk: Dict[str, Any]
    signer: Any


class DualKeyManager:
    """Manages overlapping ML-DSA (RFC 9964) and classical ECDSA JWKS key lifecycles."""

    def __init__(self, pq_alg: str = "ML-DSA-65", classical_alg: str = "ES384") -> None:
        if pq_alg not in _MLDSA_MAP:
            raise JwtBridgeError("ERR_ALG_NOT_ALLOWED", f"Unsupported pq_alg={pq_alg}")
        if classical_alg not in _EC_MAP:
            raise JwtBridgeError("ERR_ALG_NOT_ALLOWED", f"Unsupported classical_alg={classical_alg}")
        self.pq_alg = pq_alg
        self.classical_alg = classical_alg
        self._pq_slots: List[_KeySlot] = [
            self._gen_pq_slot("active"),
            self._gen_pq_slot("next"),
        ]
        self._ec_slots: List[_KeySlot] = [
            self._gen_ec_slot("active"),
            self._gen_ec_slot("next"),
        ]

    def _gen_pq_slot(self, state: str) -> _KeySlot:
        priv_cls, _ = _MLDSA_MAP[self.pq_alg]
        seed = os.urandom(32)
        priv_obj = priv_cls.from_seed_bytes(seed)
        pub_raw = priv_obj.public_key().public_bytes_raw()
        base_pub = {
            "kty": "AKP",
            "kid": "",
            "use": "sig",
            "alg": self.pq_alg,
            "pub": b64u_encode(pub_raw),
        }
        kid = f"pq-{compute_jwk_thumbprint(base_pub)[:16]}"
        base_pub["kid"] = kid
        priv_jwk = {**base_pub, "priv": b64u_encode(seed)}
        return _KeySlot(
            state=state,
            private_jwk=priv_jwk,
            public_jwk=sanitize_public_jwk(priv_jwk),
            signer=priv_obj,
        )

    def _gen_ec_slot(self, state: str) -> _KeySlot:
        curve, crv_name, _, coord_len = _EC_MAP[self.classical_alg]
        priv_obj = ec.generate_private_key(curve)
        nums = priv_obj.public_key().public_numbers()
        base_pub = {
            "kty": "EC",
            "kid": "",
            "use": "sig",
            "alg": self.classical_alg,
            "crv": crv_name,
            "x": b64u_encode(nums.x.to_bytes(coord_len, "big")),
            "y": b64u_encode(nums.y.to_bytes(coord_len, "big")),
        }
        kid = f"ec-{compute_jwk_thumbprint(base_pub)[:16]}"
        base_pub["kid"] = kid
        d_bytes = priv_obj.private_numbers().private_value.to_bytes(coord_len, "big")
        priv_jwk = {**base_pub, "d": b64u_encode(d_bytes)}
        return _KeySlot(
            state=state,
            private_jwk=priv_jwk,
            public_jwk=sanitize_public_jwk(priv_jwk),
            signer=priv_obj,
        )

    def rotate_keys(self) -> None:
        self._pq_slots = [
            _KeySlot(
                state="retiring" if s.state == "active" else "active",
                private_jwk=s.private_jwk,
                public_jwk=s.public_jwk,
                signer=s.signer,
            )
            for s in self._pq_slots
            if s.state != "retiring"
        ]
        self._pq_slots.append(self._gen_pq_slot("next"))

        self._ec_slots = [
            _KeySlot(
                state="retiring" if s.state == "active" else "active",
                private_jwk=s.private_jwk,
                public_jwk=s.public_jwk,
                signer=s.signer,
            )
            for s in self._ec_slots
            if s.state != "retiring"
        ]
        self._ec_slots.append(self._gen_ec_slot("next"))

    def export_public_jwks(self, include_next: bool = True) -> Dict[str, List[Dict[str, Any]]]:
        allowed = {"active", "retiring"} | ({"next"} if include_next else set())
        keys = [
            sanitize_public_jwk(s.private_jwk)
            for s in (*self._pq_slots, *self._ec_slots)
            if s.state in allowed
        ]
        return {"keys": keys}

    def sign_mldsa_jwt(self, claims: Dict[str, Any]) -> str:
        slot = next((s for s in self._pq_slots if s.state == "active"), None)
        if slot is None:
            raise JwtBridgeError("ERR_NO_ACTIVE_KEY", "No active ML-DSA key")
        header = {"alg": self.pq_alg, "typ": "JWT", "kid": slot.public_jwk["kid"]}
        signing_input = (
            f"{b64u_encode(json.dumps(header, separators=(',', ':')).encode())}."
            f"{b64u_encode(json.dumps(claims, separators=(',', ':')).encode())}"
        )
        sig = slot.signer.sign(signing_input.encode("utf-8"))
        return f"{signing_input}.{b64u_encode(sig)}"

    def sign_classical_jwt(self, claims: Dict[str, Any]) -> str:
        slot = next((s for s in self._ec_slots if s.state == "active"), None)
        if slot is None:
            raise JwtBridgeError("ERR_NO_ACTIVE_KEY", "No active classical key")
        header = {"alg": self.classical_alg, "typ": "JWT", "kid": slot.public_jwk["kid"]}
        signing_input = (
            f"{b64u_encode(json.dumps(header, separators=(',', ':')).encode())}."
            f"{b64u_encode(json.dumps(claims, separators=(',', ':')).encode())}"
        )
        _, _, digest, coord_len = _EC_MAP[self.classical_alg]
        der_sig = slot.signer.sign(signing_input.encode("utf-8"), ec.ECDSA(digest))
        r, s = decode_dss_signature(der_sig)
        raw_sig = r.to_bytes(coord_len, "big") + s.to_bytes(coord_len, "big")
        return f"{signing_input}.{b64u_encode(raw_sig)}"

    def issue_dual_tokens(self, claims: Dict[str, Any]) -> Tuple[str, str]:
        return self.sign_mldsa_jwt(claims), self.sign_classical_jwt(claims)


def verify_jwt_strict(
    token: str,
    jwks: Dict[str, List[Dict[str, Any]]],
    allowed_algs: Iterable[str] = (
        "ML-DSA-44",
        "ML-DSA-65",
        "ML-DSA-87",
        "ES256",
        "ES384",
        "ES512",
    ),
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Verifies JWT strictly against JWKS with algorithm-confusion & alg=none protection."""
    parts = token.split(".")
    if len(parts) != 3:
        raise JwtBridgeError("ERR_MALFORMED_JWT", "JWT must have 3 segments")

    try:
        header = json.loads(b64u_decode(parts[0]))
        payload = json.loads(b64u_decode(parts[1]))
    except Exception as exc:
        raise JwtBridgeError("ERR_MALFORMED_JWT", "Invalid JWT encoding") from exc

    alg = header.get("alg")
    kid = header.get("kid")
    if not alg or str(alg).lower() == "none":
        raise JwtBridgeError("ERR_ALG_NONE", "Unsecured alg=none tokens are forbidden")
    if str(alg).startswith("HS"):
        raise JwtBridgeError("ERR_ALG_CONFUSION", f"Symmetric algorithm {alg} rejected against JWKS")
    if alg not in set(allowed_algs):
        raise JwtBridgeError("ERR_ALG_NOT_ALLOWED", f"Algorithm {alg} is not allowed")
    if not kid:
        raise JwtBridgeError("ERR_MISSING_KID", "JWT header must include kid")

    jwk = next((k for k in jwks.get("keys", []) if k.get("kid") == kid), None)
    if jwk is None:
        raise JwtBridgeError("ERR_UNKNOWN_KID", f"No JWK found for kid={kid}")

    signing_input = f"{parts[0]}.{parts[1]}".encode("utf-8")
    sig_bytes = b64u_decode(parts[2])

    if alg in _MLDSA_MAP:
        if jwk.get("kty") != "AKP" or jwk.get("alg") != alg or not jwk.get("pub"):
            raise JwtBridgeError(
                "ERR_ALG_CONFUSION",
                f"Key type/algorithm mismatch for {alg}",
            )
        _, pub_cls = _MLDSA_MAP[alg]
        pub_key = pub_cls.from_public_bytes(b64u_decode(jwk["pub"]))
        try:
            pub_key.verify(sig_bytes, signing_input)
        except InvalidSignature as exc:
            raise JwtBridgeError("ERR_INVALID_SIGNATURE", "ML-DSA verification failed") from exc
        return header, payload

    if alg in _EC_MAP:
        curve, crv_name, digest, coord_len = _EC_MAP[alg]
        if jwk.get("kty") != "EC" or jwk.get("crv") != crv_name or (jwk.get("alg") and jwk.get("alg") != alg):
            raise JwtBridgeError(
                "ERR_ALG_CONFUSION",
                f"Key type/curve mismatch for {alg}",
            )
        if len(sig_bytes) != 2 * coord_len:
            raise JwtBridgeError("ERR_INVALID_SIGNATURE", "Malformed ECDSA signature length")
        x = int.from_bytes(b64u_decode(jwk["x"]), "big")
        y = int.from_bytes(b64u_decode(jwk["y"]), "big")
        pub_key = ec.EllipticCurvePublicNumbers(x, y, curve).public_key()
        r = int.from_bytes(sig_bytes[:coord_len], "big")
        s = int.from_bytes(sig_bytes[coord_len:], "big")
        try:
            pub_key.verify(encode_dss_signature(r, s), signing_input, ec.ECDSA(digest))
        except InvalidSignature as exc:
            raise JwtBridgeError("ERR_INVALID_SIGNATURE", "ECDSA verification failed") from exc
        return header, payload

    raise JwtBridgeError("ERR_ALG_NOT_ALLOWED", f"Unsupported alg={alg}")


__all__ = [
    "DualKeyManager",
    "JwtBridgeError",
    "b64u_decode",
    "b64u_encode",
    "compute_jwk_thumbprint",
    "sanitize_public_jwk",
    "verify_jwt_strict",
]
