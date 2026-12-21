// Checking who answers for an agent: the credential, the statement, the mandate and the revocations, with only public
// information. Follows SPEC.md. A separate implementation from Nebula Cloud's, so each can check the other.
import { createPublicKey, verify as verifySignature } from "node:crypto";
import { b64, checkJws, hash, json, readJws, sha256, unb64 } from "./jose.js";

export const TYP = {
  credential: "nebula-credential+jwt", statement: "nebula-statement+jwt", agent: "nebula-agent-statement+jwt",
  passkey: "nebula-passkey-statement", revocations: "nebula-revocations+jwt",
  receipt: "nebula-receipt+jwt", directory: "nebula-directory+jwt",
};
/** What only a person can sign, whatever a mandate says. */
export const PERSONS_OWN = ["job-offer", "job-widen", "job-accept", "job-done", "mandate", "agent-listing"];
const DAY = 86_400;
export const SKEW = 300, MAX_DOC = 1024 * 1024;
export const nowSecs = () => Math.floor(Date.now() / 1000);
export const need = (ok, why) => { if (!ok) throw new Error(why); };

export function originOf(raw) { try { const o = new URL(raw).origin; return o === "null" ? undefined : o; } catch { return undefined; } }

/** A statement's claims, NOT checked: only to choose the issuer or the kind. */
export function peek(signed) {
  try {
    if (String(signed).split(".").length === 3) return readJws(signed).claims;
    return json(unb64(json(unb64(signed.trim()), "statement").claims), "claims");
  } catch { return {}; }
}

function credential(jws, jwks) {
  const read = readJws(jws, TYP.credential);
  const key = jwks?.keys?.find?.((k) => k.kid === read.header.kid && k.crv === "Ed25519");
  need(key, "the credential's key isn't its issuer's");
  checkJws(read, key);
  return read.claims;
}
function byCredential(claims, cred, now) {
  need(Number.isInteger(claims.iat), "the statement has no time");
  need(claims.iat >= cred.iat && claims.iat <= cred.exp, "the statement wasn't signed while its credential held");
  need(claims.iat <= now + SKEW, "the statement is dated in the future");
  need(claims.sub === cred.sub, "the statement's signer isn't the credential's key");
  need(claims.iss === cred.iss, "the statement and its credential name different issuers");
  return { claims, issuer: cred.iss, account: String(cred.account), name: String(cred.name ?? ""), custody: cred.custody, passkey: cred.passkey, signer: cred.sub };
}
function passkeyStatement(signed, jwks, now) {
  const e = json(unb64(signed.trim()), "statement");
  need(e?.typ === TYP.passkey, "not a passkey's statement");
  const cred = credential(e.credential, jwks);
  need(cred.custody === "passkey", "the credential isn't a passkey's");
  const claims = unb64(e.claims);
  checkAssertion(e, { challenge: b64(sha256(claims)), origin: cred.origin, rpId: cred.rp_id, jwk: cred.cnf?.jwk });
  return byCredential(json(claims, "claims"), cred, now);
}
/** WebAuthn's assertion check: the person was there and verified, on that site, for exactly this challenge. */
export function checkAssertion(e, { challenge, origin, rpId, jwk }) {
  const client = unb64(e.clientDataJSON), auth = unb64(e.authenticatorData), c = json(client, "client data");
  need(c.type === "webauthn.get", "not a passkey sign-off");
  need(String(c.challenge).replace(/=+$/, "") === challenge, "signed for something else");
  need(c.origin === origin, "signed on another site");
  need(auth.length >= 37 && auth.subarray(0, 32).equals(sha256(rpId)), "a passkey of another site");
  need((auth[32] & 5) === 5, "the person wasn't verified (no fingerprint, face or PIN)");
  const ec = jwk?.kty === "EC" && jwk.crv === "P-256", ed = jwk?.kty === "OKP" && jwk.crv === "Ed25519";
  need(ec || ed, "not a passkey's key");
  const key = createPublicKey({ key: ec ? { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y } : { kty: "OKP", crv: "Ed25519", x: jwk.x }, format: "jwk" });
  need(verifySignature(ec ? "sha256" : null, Buffer.concat([auth, sha256(client)]), key, unb64(e.signature)), "the passkey's signature doesn't check out");
}
function agentStatement(signed, jwks, now) {
  const read = readJws(signed, TYP.agent);
  const person = checkSignatures(read.header.nebula_mandate ?? "", jwks, now);
  need(!person.agent, "an agent can't hand on its mandate");
  const m = person.claims, c = read.claims, scope = m.scope ?? {};
  need(m.kind === "mandate", "the agent's statement carries no mandate");
  checkJws(read, m.agent?.jwk);
  need(c.sub === m.agent.jwk.kid, "the statement's signer isn't the mandate's agent");
  need(c.iss === m.iss, "the statement and its mandate name different issuers");
  need(Number.isInteger(c.iat) && c.iat >= m.iat && c.iat <= m.exp, "the statement wasn't signed while its mandate held");
  need(c.iat <= now + SKEW, "the statement is dated in the future");
  need(!PERSONS_OWN.includes(c.kind), `${c.kind} is the person's own to sign, not an agent's`);
  need(scope.actions?.includes(c.kind), `the mandate doesn't let the agent sign ${c.kind}`);
  if (c.kind === "job-delivery")
    need(scope.tasks?.some((t) => t.task === c.job && originOf(t.server) === originOf(c.aud)), "the mandate doesn't cover that task");
  need((scope.workspace || "personal") === (c.workspace || "personal"), "the mandate doesn't cover that workspace");
  if (scope.projects?.length) need(scope.projects.includes(c.project), "the mandate doesn't cover that project");
  need(m.agent.harness === "any" || m.agent.harness === c.agent, "the mandate is for another agent");
  return { ...person, claims: c, custody: "agent", agent: { id: m.jti, label: m.agent.label, harness: m.agent.harness, until: m.exp, approvedWith: person.custody } };
}
/** The signatures and limits only. Use `Issuers.check`, which also checks revocations. */
export function checkSignatures(signed, jwks, now = nowSecs()) {
  if (String(signed).trim().split(".").length !== 3) return passkeyStatement(signed, jwks, now);
  const read = readJws(signed);
  if (read.header.typ === TYP.agent) return agentStatement(signed, jwks, now);
  const s = readJws(signed, TYP.statement), cred = credential(s.header.nebula_cred ?? "", jwks);
  need(cred.custody === "server", "the credential isn't for a server-held key");
  checkJws(s, cred.cnf?.jwk);
  return byCredential(s.claims, cred, now);
}

/** An issuer's signed revocation list: only its signed payload is read. */
export function readRevocations(doc, jwks, origin, now = nowSecs()) {
  const read = readJws(doc?.jws ?? "", TYP.revocations), key = jwks.keys.find((k) => k.kid === read.header.kid);
  need(key, "the revocation list isn't signed by its issuer");
  checkJws(read, key);
  const c = read.claims;
  need(c.iss === origin, "the revocation list is another issuer's");
  need(Number.isInteger(c.iat) && c.iat + DAY >= now && c.iat <= now + SKEW, "the revocation list is out of date");
  const map = (l, id) => new Map((l ?? []).map((e) => [e[id], e.revoked_at ?? 0]));
  return { mandates: map(c.mandates, "jti"), passkeys: map(c.passkeys, "id"), keys: map(c.keys, "kid") };
}
/** What a receipt for a confirmed task names. */
export const receiptNames = (job, terms, accept, delivery, done) => ({ kind: "job-receipt", job, terms, accept, delivery, done });
/** A receipt's time, if `home` (the offer's own issuer: no other's counts) signed it for exactly `names`, confirmed at `confirmed`. */
export function readReceipt(signed, home, names, confirmed, now = nowSecs()) {
  const read = readJws(signed, TYP.receipt), key = home.jwks.keys.find((k) => k.kid === read.header.kid), c = read.claims;
  need(key, "the receipt isn't signed by the offer's issuer");
  checkJws(read, key);
  need(originOf(c.iss) === home.origin, "the receipt is another issuer's");
  for (const [k, v] of Object.entries(names)) need(c[k] === v, `the receipt is of another record (its ${k})`);
  need(Number.isInteger(c.iat) && c.iat <= now + SKEW, "the receipt is dated in the future, or not at all");
  need(c.iat >= confirmed, "the receipt is dated before the confirmation");
  return c.iat;
}
/** When the vouching for `checked` was withdrawn (0: at an unknown time), or undefined. */
export function revokedAt(checked, revoked) {
  const at = [checked.agent && revoked.mandates.get(checked.agent.id), checked.passkey && revoked.passkeys.get(checked.passkey), revoked.keys.get(checked.signer)].filter((t) => t !== undefined);
  return at.length ? Math.min(...at) : undefined;
}

export async function fetchJson(url, init = {}) {
  need(new URL(url).protocol === "https:", "only https");
  const r = await fetch(url, { ...init, redirect: "error", signal: AbortSignal.timeout(10_000) });
  const parts = []; let size = 0;
  for await (const p of r.body ?? []) { size += p.length; need(size <= MAX_DOC, "too long an answer"); parts.push(p); }
  need(r.ok || init.method === "POST", `HTTP ${r.status}`);
  return json(Buffer.concat(parts), "answer");
}

/** The issuers you trust. Others are refused and never fetched. */
export class Issuers {
  constructor(trusted, { own, get = fetchJson } = {}) {
    this.trusted = trusted.map((t) => { const o = originOf(t); need(o?.startsWith("https://"), `${t}: only https`); return o; });
    this.own = own; this.get = get; this.kept = new Map();
  }
  async issuer(origin, { fresh = false, now = nowSecs() } = {}) {
    if (this.own && origin === this.own.origin) return this.own.issuer(now);
    need(this.trusted.includes(origin), `issued by ${origin ?? "no one"}, which this server doesn't trust`);
    const kept = this.kept.get(origin);
    if (!fresh && kept && now - kept.at < 300) return kept;
    const jwks = await this.get(`${origin}/.well-known/jwks.json`);
    need(Array.isArray(jwks?.keys), `${origin}'s keys aren't a JWK Set`);
    const revoked = readRevocations(await this.get(`${origin}/.well-known/nebula-revocations.json`), jwks, origin, now);
    const issuer = { origin, jwks, revoked, at: now };
    this.kept.set(origin, issuer);
    return issuer;
  }
  /** Who signed, under which limits. `fresh`: re-read the issuer's revocations first (do this before accepting work). */
  async check(signed, { fresh = false, now = nowSecs() } = {}) {
    const issuer = await this.issuer(originOf(peek(signed).iss), { fresh, now });
    const c = checkSignatures(signed, issuer.jwks, now);
    need(originOf(c.issuer) === issuer.origin, "the credential is another issuer's");
    c.revokedAt = revokedAt(c, issuer.revoked);
    return c;
  }
  async accept(signed, opts) {
    const c = await this.check(signed, { fresh: true, ...opts });
    need(c.revokedAt === undefined, c.custody === "agent" ? "the agent's mandate was revoked, or its person's key withdrawn" : "the key that signed it was withdrawn");
    return c;
  }
  /** How a record on `home` names a signer: `bob`, or `bob@other.example` for another server's. */
  party(c, home) {
    need(/^[A-Za-z0-9_-]{1,64}$/.test(c.account), "the signer's account isn't a plain name");
    return originOf(c.issuer) === home ? c.account : `${c.account}@${new URL(c.issuer).host}`;
  }
  /**
   * A task's whole record: offer, take, deliveries, confirmation. A step signed under something revoked later still
   * counts only if the poster confirmed it before the revocation: the agent's own date proves nothing, the poster's does.
   * With the poster's server's `receipt`, its time is the one that counts, for the confirmation too; one that doesn't
   * check out counts for nothing (`receiptProblem`). `fresh`: re-read every issuer's revocations first.
   */
  async record(chain, now = nowSecs(), { receipt, fresh = false } = {}) {
    need(chain.length >= 1 && chain.length <= 20, "not a task's record");
    const steps = [];
    if (fresh) for (const o of new Set(chain.map((s) => originOf(peek(s).iss)))) await this.issuer(o, { fresh, now });
    for (const s of chain) steps.push({ hash: hash(s), ...(await this.check(s, { now })) });
    const [offer, ...rest] = steps, home = originOf(offer.issuer), t = offer.claims;
    need(t.kind === "job-offer" && !offer.agent && offer.account === t.buyer, "not a person's offer");
    let terms = offer.hash, take, done; const deliveries = [];
    for (const s of rest) {
      const c = s.claims; s.party = this.party(s, home);
      need(!done, "a step after the confirmation"); need(c.job === t.jti, "a step of another task");
      if (c.kind === "job-widen") { need(!take && !s.agent && s.party === t.buyer && c.prev === terms, "not the poster's widening"); terms = s.hash; }
      else if (c.kind === "job-accept") { need(!take && !s.agent && c.offer === terms && s.party !== t.buyer, "not a person's take of these terms"); take = s; }
      else if (c.kind === "job-delivery") { need(take && s.party === take.party, "a delivery by someone who didn't take it"); deliveries.push(s); }
      else if (c.kind === "job-done") {
        need(take && !s.agent && s.party === t.buyer && c.accept === take.hash, "not the poster's confirmation");
        s.delivery = deliveries.find((d) => d.hash === c.delivery); need(s.delivery, "a confirmation of no delivery here"); done = s;
      } else throw new Error("a step that isn't part of a task");
    }
    let receiptAt, receiptProblem;
    if (receipt) try {
      need(done, "nothing is confirmed yet");
      receiptAt = readReceipt(receipt, await this.issuer(home, { now }), receiptNames(t.jti, terms, take.hash, done.delivery.hash, done.hash), done.claims.iat, now);
    } catch (e) { receiptProblem = e.message; }
    // Without a receipt nothing names the confirmation, so its own signer has to stand.
    const holds = (s) => s.revokedAt === undefined || (receiptAt !== undefined ? receiptAt < s.revokedAt : Boolean(done) && s !== done && done.claims.iat < s.revokedAt);
    for (const s of [offer, take, done, done?.delivery].filter(Boolean)) need(holds(s), "a step it rests on was withdrawn before it was confirmed");
    return { offer, terms, take, deliveries: deliveries.map((d) => ({ ...d, withdrawn: d.revokedAt !== undefined && !(d.hash === done?.delivery.hash) })), done, receiptAt, receiptProblem, state: done ? "done" : deliveries.length ? "delivered" : take ? "taken" : "open" };
  }
}
export { hash } from "./jose.js";
