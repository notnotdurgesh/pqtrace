import { describe, expect, it } from "vitest";
import {
  DualKeyManager,
  JwtBridgeError,
  b64uDecode,
  b64uEncode,
  computeJwkThumbprint,
  sanitizePublicJwk,
  verifyJwtStrict,
} from "../src/index.js";

describe("@pqtrace/jwt-bridge", () => {
  it("issues and verifies RFC 9964 ML-DSA-65 + ES384 dual tokens with rotating JWKS", () => {
    const mgr = new DualKeyManager({ pqAlg: "ML-DSA-65", classicalAlg: "ES384" });
    const jwks1 = mgr.exportPublicJwks();

    const akp = jwks1.keys.find((k) => k.kty === "AKP");
    expect(akp).toBeDefined();
    expect(akp?.alg).toBe("ML-DSA-65");
    expect(akp?.priv).toBeUndefined();
    expect(computeJwkThumbprint(akp!).length).toBeGreaterThan(20);

    const { pqToken, classicalToken } = mgr.issueDualTokens({ sub: "user_123", role: "admin" });

    const vPq = verifyJwtStrict(pqToken, jwks1);
    expect(vPq.header.alg).toBe("ML-DSA-65");
    expect(vPq.payload.sub).toBe("user_123");

    const vEc = verifyJwtStrict(classicalToken, jwks1);
    expect(vEc.header.alg).toBe("ES384");
    expect(vEc.payload.sub).toBe("user_123");

    // Overlapping key rotation: old active tokens still verify under retiring kid
    mgr.rotateKeys();
    const jwks2 = mgr.exportPublicJwks();
    expect(verifyJwtStrict(pqToken, jwks2).payload.sub).toBe("user_123");
    expect(verifyJwtStrict(classicalToken, jwks2).payload.sub).toBe("user_123");
  });

  it("blocks alg=none, HS256 confusion, and kid-to-kty mismatch attacks", () => {
    const mgr = new DualKeyManager();
    const jwks = mgr.exportPublicJwks();
    const akpKid = jwks.keys.find((k) => k.kty === "AKP")!.kid;
    const ecKid = jwks.keys.find((k) => k.kty === "EC")!.kid;

    const payload = b64uEncode(Buffer.from(JSON.stringify({ sub: "attacker" })));

    // 1. alg=none
    const noneJwt = `${b64uEncode(Buffer.from(JSON.stringify({ alg: "none", kid: akpKid })))}.${payload}.`;
    expect(() => verifyJwtStrict(noneJwt, jwks)).toThrow(JwtBridgeError);

    // 2. HS256 confusion against AKP public key
    const hsJwt = `${b64uEncode(Buffer.from(JSON.stringify({ alg: "HS256", kid: akpKid })))}.${payload}.ZmFrZQ`;
    expect(() => verifyJwtStrict(hsJwt, jwks)).toThrow(/Symmetric algorithm HS256 rejected/);

    // 3. Using an EC kid with ML-DSA-65 header alg
    const mismatchJwt = `${b64uEncode(Buffer.from(JSON.stringify({ alg: "ML-DSA-65", kid: ecKid })))}.${payload}.ZmFrZQ`;
    expect(() => verifyJwtStrict(mismatchJwt, jwks)).toThrow(/Key type\/algorithm mismatch/);
  });

  it("sanitizes all private JWK fields before public JWKS export", () => {
    const sanitized = sanitizePublicJwk({
      kty: "AKP",
      kid: "k1",
      alg: "ML-DSA-65",
      pub: b64uEncode(new Uint8Array(1952)),
      priv: b64uEncode(new Uint8Array(32)),
      d: "secret",
      p: "secret",
    });
    expect(sanitized.priv).toBeUndefined();
    expect((sanitized as Record<string, unknown>).d).toBeUndefined();
    expect((sanitized as Record<string, unknown>).p).toBeUndefined();
    expect(b64uDecode(sanitized.pub!).length).toBe(1952);
  });
});
