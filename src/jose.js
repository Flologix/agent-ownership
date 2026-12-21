// The few JOSE pieces the rules need: Ed25519 JWS, thumbprints (RFC 7638), hashes. Node's own crypto, nothing else.
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";

export const b64 = (x) => Buffer.from(typeof x === "string" || Buffer.isBuffer(x) ? x : JSON.stringify(x)).toString("base64url");
export const sha256 = (x) => createHash("sha256").update(x).digest();
/** A signed statement's hash: how a later step names it. */
export const hash = (signed) => sha256(signed.trim()).toString("base64url");

export function unb64(text) {
  if (typeof text !== "string" || !/^[A-Za-z0-9_-]*$/.test(text)) throw new Error("not base64url");
  return Buffer.from(text, "base64url");
}
export function json(bytes, what) {
  try { return JSON.parse(bytes.toString("utf8")); } catch { throw new Error(`bad ${what}`); }
}
/** The key's RFC 7638 thumbprint: its `kid`. */
export function thumbprint(jwk) {
  const canonical = jwk.kty === "EC"
    ? `{"crv":"${jwk.crv}","kty":"EC","x":"${jwk.x}","y":"${jwk.y}"}`
    : `{"crv":"${jwk.crv}","kty":"OKP","x":"${jwk.x}"}`;
  return sha256(canonical).toString("base64url");
}

/** An Ed25519 key held here. `private` is its JWK with `d`: keep it in a file only its owner reads. */
export class Key {
  constructor(privateJwk) {
    this.private = privateJwk;
    this.key = createPrivateKey({ key: privateJwk, format: "jwk" });
    const { x } = privateJwk;
    this.kid = thumbprint({ kty: "OKP", crv: "Ed25519", x });
    this.jwk = { kty: "OKP", crv: "Ed25519", x, kid: this.kid, alg: "EdDSA", use: "sig" };
  }
  static make() { return new Key(generateKeyPairSync("ed25519").privateKey.export({ format: "jwk" })); }
  sign(typ, claims, header = {}) {
    const input = `${b64({ alg: "EdDSA", typ, kid: this.kid, ...header })}.${b64(claims)}`;
    return `${input}.${sign(null, Buffer.from(input), this.key).toString("base64url")}`;
  }
}

/** Reads a compact JWS of type `typ` without checking its signature. */
export function readJws(jws, typ) {
  const parts = String(jws).trim().split(".");
  if (parts.length !== 3) throw new Error("not a compact JWS");
  const header = json(unb64(parts[0]), "header");
  if (header?.alg !== "EdDSA" || (typ && header.typ !== typ)) throw new Error(`not a ${typ ?? "JWS"} signed with EdDSA`);
  return { header, claims: json(unb64(parts[1]), "claims"), input: `${parts[0]}.${parts[1]}`, signature: unb64(parts[2]) };
}
export function checkJws(read, jwk) {
  if (jwk?.kty !== "OKP" || jwk.crv !== "Ed25519") throw new Error("no Ed25519 key");
  const key = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: jwk.x }, format: "jwk" });
  if (!verify(null, Buffer.from(read.input), key, read.signature)) throw new Error("the signature doesn't check out");
}
