// A stand-in for a person's device: a software passkey. Tests only.
import { createHash, generateKeyPairSync, sign } from "node:crypto";
const sha = (x) => createHash("sha256").update(x).digest(), en = (b) => Buffer.from(b).toString("base64url");
export class Device {
  constructor(site) { this.site = site; this.id = en(sha(site + Math.random())); this.pair = generateKeyPairSync("ec", { namedCurve: "P-256" }); }
  auth(flags = 5) { return Buffer.concat([sha("localhost"), Buffer.from([flags, 0, 0, 0, 1])]); }
  client(type, challenge) { return Buffer.from(JSON.stringify({ type, challenge, origin: this.site })); }
  create(challenge) { return { id: this.id, publicKey: en(this.pair.publicKey.export({ format: "der", type: "spki" })), clientDataJSON: en(this.client("webauthn.create", challenge)), authenticatorData: en(this.auth()) }; }
  get(challenge, flags) { const a = this.auth(flags), c = this.client("webauthn.get", challenge); return { authenticatorData: en(a), clientDataJSON: en(c), signature: en(sign("sha256", Buffer.concat([a, sha(c)]), this.pair.privateKey)) }; }
}
