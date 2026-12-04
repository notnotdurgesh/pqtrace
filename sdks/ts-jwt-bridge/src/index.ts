import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign as nodeSign, verify as nodeVerify } from "node:crypto";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";

export type MlDsaAlg = "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87";
export type ClassicalEcAlg = "ES256" | "ES384" | "ES512";
export type SupportedAlg = MlDsaAlg | ClassicalEcAlg;
export type KeyLifecycleState = "active" | "next" | "retiring";

export interface PublicJwk {
  kty: "AKP" | "EC" | "RSA";
  kid: string;
  use?: "sig";
  alg?: string;
  // RFC 9964 AKP public key
  pub?: string;
  // EC public key fields
  crv?: string;
  x?: string;
  y?: string;
  // RSA public key fields
  n?: string;
  e?: string;
  [key: string]: unknown;
}

export interface PrivateJwk extends PublicJwk {
  // RFC 9964 AKP 32-byte seed-only private key
  priv?: string;
  // Classical EC/RSA private scalar
  d?: string;
}

export interface JwksDocument {
  keys: PublicJwk[];
}

export class JwtBridgeError extends Error {
  constructor(public readonly code: string, message: string) {
    super(message);
    this.name = "JwtBridgeError";
  }
}

const SENSITIVE_JWK_FIELDS = ["priv", "d", "p", "q", "dp", "dq", "qi", "oth", "k"] as const;

function getMlDsaImpl(alg: MlDsaAlg) {
  switch (alg) {
    case "ML-DSA-44":
      return ml_dsa44;
    case "ML-DSA-65":
      return ml_dsa65;
    case "ML-DSA-87":
      return ml_dsa87;
  }
}

function ecCurveForAlg(alg: ClassicalEcAlg): { namedCurve: string; jwkCrv: string; hash: string } {
  switch (alg) {
    case "ES256":
      return { namedCurve: "prime256v1", jwkCrv: "P-256", hash: "sha256" };
    case "ES384":
      return { namedCurve: "secp384r1", jwkCrv: "P-384", hash: "sha384" };
    case "ES512":
      return { namedCurve: "secp521r1", jwkCrv: "P-521", hash: "sha512" };
  }
}

export function b64uEncode(bytes: Uint8Array | Buffer): string {
  return Buffer.from(bytes).toString("base64url");
}

export function b64uDecode(str: string): Buffer {
  return Buffer.from(str, "base64url");
}

/**
 * Computes RFC 7638 JWK Thumbprint (including RFC 9964 AKP: {"alg","kty","pub"}).
 */
export function computeJwkThumbprint(jwk: PublicJwk): string {
  let canonical: Record<string, string>;
  if (jwk.kty === "AKP") {
    if (!jwk.alg || !jwk.pub) {
      throw new JwtBridgeError("ERR_INVALID_JWK", "AKP JWK requires alg and pub for thumbprint");
    }
    canonical = { alg: jwk.alg, kty: "AKP", pub: jwk.pub };
  } else if (jwk.kty === "EC") {
    if (!jwk.crv || !jwk.x || !jwk.y) {
      throw new JwtBridgeError("ERR_INVALID_JWK", "EC JWK requires crv, x, and y for thumbprint");
    }
    canonical = { crv: jwk.crv, kty: "EC", x: jwk.x, y: jwk.y };
  } else if (jwk.kty === "RSA") {
    if (!jwk.e || !jwk.n) {
      throw new JwtBridgeError("ERR_INVALID_JWK", "RSA JWK requires e and n for thumbprint");
    }
    canonical = { e: jwk.e, kty: "RSA", n: jwk.n };
  } else {
    throw new JwtBridgeError("ERR_INVALID_JWK", `Unsupported kty: ${String(jwk.kty)}`);
  }

  // Keys already inserted in lexicographical order
  const json = JSON.stringify(canonical);
  return createHash("sha256").update(json, "utf8").digest("base64url");
}

/**
 * Strips all private scalar / seed fields from a JWK so private material can never leak into /.well-known/jwks.json.
 */
export function sanitizePublicJwk(jwk: PrivateJwk | PublicJwk): PublicJwk {
  const copy: Record<string, unknown> = { ...jwk };
  for (const field of SENSITIVE_JWK_FIELDS) {
    delete copy[field];
  }
  if (copy.kty === "AKP") {
    return {
      kty: "AKP",
      kid: String(copy.kid),
      use: "sig",
      alg: String(copy.alg),
      pub: String(copy.pub),
    };
  }
  if (copy.kty === "EC") {
    return {
      kty: "EC",
      kid: String(copy.kid),
      use: "sig",
      alg: copy.alg ? String(copy.alg) : undefined,
      crv: String(copy.crv),
      x: String(copy.x),
      y: String(copy.y),
    };
  }
  return copy as PublicJwk;
}

interface ManagedKeySlot {
  state: KeyLifecycleState;
  privateJwk: PrivateJwk;
  publicJwk: PublicJwk;
  seedOrPem: Uint8Array | string;
}

export class DualKeyManager {
  private pqKeys: ManagedKeySlot[] = [];
  private classicalKeys: ManagedKeySlot[] = [];
  private readonly pqAlg: MlDsaAlg;
  private readonly classicalAlg: ClassicalEcAlg;

  constructor(options?: { pqAlg?: MlDsaAlg; classicalAlg?: ClassicalEcAlg }) {
    this.pqAlg = options?.pqAlg ?? "ML-DSA-65";
    this.classicalAlg = options?.classicalAlg ?? "ES384";

    this.pqKeys.push(this.generatePqSlot("active"));
    this.pqKeys.push(this.generatePqSlot("next"));

    this.classicalKeys.push(this.generateClassicalSlot("active"));
    this.classicalKeys.push(this.generateClassicalSlot("next"));
  }

  private generatePqSlot(state: KeyLifecycleState): ManagedKeySlot {
    const impl = getMlDsaImpl(this.pqAlg);
    const seed = cryptoRandomBytes(32);
    const kp = impl.keygen(seed);
    const pubB64 = b64uEncode(kp.publicKey);
    const privSeedB64 = b64uEncode(seed);

    const basePub: PublicJwk = {
      kty: "AKP",
      kid: "",
      use: "sig",
      alg: this.pqAlg,
      pub: pubB64,
    };
    const kid = `pq-${computeJwkThumbprint(basePub).slice(0, 16)}`;
    basePub.kid = kid;

    const privateJwk: PrivateJwk = {
      ...basePub,
      priv: privSeedB64, // RFC 9964 seed-only 32-byte representation
    };

    return {
      state,
      privateJwk,
      publicJwk: sanitizePublicJwk(privateJwk),
      seedOrPem: seed,
    };
  }

  private generateClassicalSlot(state: KeyLifecycleState): ManagedKeySlot {
    const cfg = ecCurveForAlg(this.classicalAlg);
    const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: cfg.namedCurve });
    const exportedPub = publicKey.export({ format: "jwk" }) as PublicJwk;
    const basePub: PublicJwk = {
      kty: "EC",
      kid: "",
      use: "sig",
      alg: this.classicalAlg,
      crv: exportedPub.crv,
      x: exportedPub.x,
      y: exportedPub.y,
    };
    const kid = `ec-${computeJwkThumbprint(basePub).slice(0, 16)}`;
    basePub.kid = kid;

    const privatePem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
    const exportedPriv = privateKey.export({ format: "jwk" }) as PrivateJwk;
    const privateJwk: PrivateJwk = { ...basePub, d: exportedPriv.d };

    return {
      state,
      privateJwk,
      publicJwk: sanitizePublicJwk(privateJwk),
      seedOrPem: privatePem,
    };
  }

  /**
   * Rotates overlapping keys: active -> retiring, next -> active, and provisions fresh next keys.
   * Retiring keys remain in /.well-known/jwks.json during the overlap window.
   */
  rotateKeys(): void {
    this.pqKeys = this.pqKeys
      .filter((k) => k.state !== "retiring")
      .map((k) => ({ ...k, state: k.state === "active" ? "retiring" : "active" }));
    this.pqKeys.push(this.generatePqSlot("next"));

    this.classicalKeys = this.classicalKeys
      .filter((k) => k.state !== "retiring")
      .map((k) => ({ ...k, state: k.state === "active" ? "retiring" : "active" }));
    this.classicalKeys.push(this.generateClassicalSlot("next"));
  }

  /**
   * Exports sanitized public JWKS document suitable for /.well-known/jwks.json.
   */
  exportPublicJwks(includeNext = true): JwksDocument {
    const allow = (s: KeyLifecycleState) => s === "active" || s === "retiring" || (includeNext && s === "next");
    const keys = [
      ...this.pqKeys.filter((k) => allow(k.state)).map((k) => sanitizePublicJwk(k.privateJwk)),
      ...this.classicalKeys.filter((k) => allow(k.state)).map((k) => sanitizePublicJwk(k.privateJwk)),
    ];
    return { keys };
  }

  signMlDsaJwt(claims: Record<string, unknown>): string {
    const slot = this.pqKeys.find((k) => k.state === "active");
    if (!slot) throw new JwtBridgeError("ERR_NO_ACTIVE_KEY", "No active ML-DSA key");

    const header = { alg: this.pqAlg, typ: "JWT", kid: slot.publicJwk.kid };
    const signingInput = `${b64uEncode(Buffer.from(JSON.stringify(header)))}.${b64uEncode(
      Buffer.from(JSON.stringify(claims))
    )}`;

    const impl = getMlDsaImpl(this.pqAlg);
    const seed = slot.seedOrPem as Uint8Array;
    const kp = impl.keygen(seed);
    const sig = impl.sign(Buffer.from(signingInput, "utf8"), kp.secretKey);
    return `${signingInput}.${b64uEncode(sig)}`;
  }

  signClassicalJwt(claims: Record<string, unknown>): string {
    const slot = this.classicalKeys.find((k) => k.state === "active");
    if (!slot) throw new JwtBridgeError("ERR_NO_ACTIVE_KEY", "No active classical key");

    const header = { alg: this.classicalAlg, typ: "JWT", kid: slot.publicJwk.kid };
    const signingInput = `${b64uEncode(Buffer.from(JSON.stringify(header)))}.${b64uEncode(
      Buffer.from(JSON.stringify(claims))
    )}`;

    const cfg = ecCurveForAlg(this.classicalAlg);
    const priv = createPrivateKey(slot.seedOrPem as string);
    const sig = nodeSign(cfg.hash, Buffer.from(signingInput, "utf8"), {
      key: priv,
      dsaEncoding: "ieee-p1363",
    });
    return `${signingInput}.${b64uEncode(sig)}`;
  }

  issueDualTokens(claims: Record<string, unknown>): { pqToken: string; classicalToken: string } {
    return {
      pqToken: this.signMlDsaJwt(claims),
      classicalToken: this.signClassicalJwt(claims),
    };
  }
}

export interface VerifiedJwt {
  header: { alg: string; kid: string; typ?: string };
  payload: Record<string, unknown>;
}

/**
 * Verifies a JWT strictly against a JWKS document with full algorithm-confusion protection:
 * 1. Rejects alg="none" and missing kid.
 * 2. Rejects symmetric HS* algorithms against public JWKS keys.
 * 3. Enforces strict kid -> kty <-> header.alg binding.
 */
export function verifyJwtStrict(
  token: string,
  jwks: JwksDocument,
  allowedAlgs: SupportedAlg[] = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ES256", "ES384", "ES512"]
): VerifiedJwt {
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new JwtBridgeError("ERR_MALFORMED_JWT", "JWT must have 3 dot-separated segments");
  }

  let header: { alg?: string; kid?: string; typ?: string };
  let payload: Record<string, unknown>;
  try {
    header = JSON.parse(b64uDecode(parts[0]).toString("utf8"));
    payload = JSON.parse(b64uDecode(parts[1]).toString("utf8"));
  } catch {
    throw new JwtBridgeError("ERR_MALFORMED_JWT", "Failed to decode JWT header or payload");
  }

  const alg = header.alg;
  const kid = header.kid;
  if (!alg || alg.toLowerCase() === "none") {
    throw new JwtBridgeError("ERR_ALG_NONE", "Unsecured alg=none tokens are forbidden");
  }
  if (alg.startsWith("HS")) {
    throw new JwtBridgeError("ERR_ALG_CONFUSION", `Symmetric algorithm ${alg} rejected against JWKS`);
  }
  if (!allowedAlgs.includes(alg as SupportedAlg)) {
    throw new JwtBridgeError("ERR_ALG_NOT_ALLOWED", `Algorithm ${alg} is not in allowlist`);
  }
  if (!kid) {
    throw new JwtBridgeError("ERR_MISSING_KID", "JWT header must specify kid");
  }

  const jwk = jwks.keys.find((k) => k.kid === kid);
  if (!jwk) {
    throw new JwtBridgeError("ERR_UNKNOWN_KID", `No JWK found for kid=${kid}`);
  }

  const signingInput = Buffer.from(`${parts[0]}.${parts[1]}`, "utf8");
  const sigBytes = b64uDecode(parts[2]);

  if (alg === "ML-DSA-44" || alg === "ML-DSA-65" || alg === "ML-DSA-87") {
    if (jwk.kty !== "AKP" || jwk.alg !== alg || !jwk.pub) {
      throw new JwtBridgeError(
        "ERR_ALG_CONFUSION",
        `Key type/algorithm mismatch: header alg=${alg} requires AKP key with matching alg`
      );
    }
    const impl = getMlDsaImpl(alg);
    const ok = impl.verify(sigBytes, signingInput, b64uDecode(jwk.pub));
    if (!ok) {
      throw new JwtBridgeError("ERR_INVALID_SIGNATURE", "ML-DSA signature verification failed");
    }
    return { header: { alg, kid, typ: header.typ }, payload };
  }

  if (alg === "ES256" || alg === "ES384" || alg === "ES512") {
    const cfg = ecCurveForAlg(alg);
    if (jwk.kty !== "EC" || jwk.crv !== cfg.jwkCrv || (jwk.alg && jwk.alg !== alg)) {
      throw new JwtBridgeError(
        "ERR_ALG_CONFUSION",
        `Key type/curve mismatch: header alg=${alg} requires EC ${cfg.jwkCrv}`
      );
    }
    const pubKey = createPublicKey({
      key: { kty: "EC", crv: jwk.crv!, x: jwk.x!, y: jwk.y! },
      format: "jwk",
    });
    const ok = nodeVerify(
      cfg.hash,
      signingInput,
      { key: pubKey, dsaEncoding: "ieee-p1363" },
      sigBytes
    );
    if (!ok) {
      throw new JwtBridgeError("ERR_INVALID_SIGNATURE", "ECDSA signature verification failed");
    }
    return { header: { alg, kid, typ: header.typ }, payload };
  }

  throw new JwtBridgeError("ERR_ALG_NOT_ALLOWED", `Unsupported alg=${alg}`);
}

function cryptoRandomBytes(n: number): Uint8Array {
  const buf = new Uint8Array(n);
  globalThis.crypto.getRandomValues(buf);
  return buf;
}
