// A gateway for one person's terminal agents: it vouches for that person and their agents, and speaks A2A to other
// servers. Two sides, on two ports:
//  - public: the keys, the revocations, the Agent Card and /a2a. Put HTTPS in front of this one.
//  - local (127.0.0.1 only): the page where the person approves with their passkey, and the agents' tools.
// The agent asks; the person signs. No private key ever leaves this process or its folder.
import { randomBytes, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { createPublicKey } from "node:crypto";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { isIP } from "node:net";
import { Key, b64, hash, json, sha256, thumbprint, unb64 } from "./jose.js";
import { Issuers, TYP, checkAssertion, checkSignatures, fetchJson, nowSecs, originOf, peek, readRevocations, receiptNames } from "./verify.js";

import { checkResults, directory, listingShape, publicJson } from "./directory.js";

export const EXTENSION = "https://flologixai.com/nebula/a2a/signed-statements/v1";
const DAY = 86_400, FRESH = 600, MAX_SAID = 16_000, MAX_DELIVERIES = 5, MAX_BODY = 128 * 1024;
const need = (ok, why) => { if (!ok) throw new Error(why); };
const id16 = () => randomBytes(8).toString("hex");
const text = (v, max, name) => { need(typeof v === "string" && v.trim() && v.length <= max, `${name}: 1 to ${max} characters`); return v.trim(); };
/** Outside text, without control or direction-changing characters. */
export const plain = (v, max = 8_000) => String(v ?? "").replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g, "").slice(0, max);
function links(list = []) {
  need(Array.isArray(list) && list.length <= 10, "at most 10 links");
  for (const l of list) need(typeof l === "string" && l.length <= 2048 && URL.canParse(l) && new URL(l).protocol === "https:", "each link is an https address");
  return list;
}

export function init(dir, { account, name, url, trust = [], publicPort = 8821, localPort = 8820 }) {
  need(/^[A-Za-z0-9_-]{1,64}$/.test(account ?? ""), "account: letters, digits, - and _ only");
  need(originOf(url)?.startsWith("https://"), "url: this gateway's public https address");
  need(!existsSync(join(dir, "gateway.json")), `${dir} already holds a gateway`);
  mkdirSync(dir, { recursive: true, mode: 0o700 }); chmodSync(dir, 0o700);
  const state = { config: { account, name: name || account, origin: originOf(url), trust, publicPort, localPort }, issuer: Key.make().private,
    token: randomBytes(24).toString("base64url"), setup: randomBytes(6).toString("hex"), passkeys: [], mandates: [], approvals: [], taken: [], posted: [] };
  writeFileSync(join(dir, "gateway.json"), JSON.stringify(state), { mode: 0o600 });
  return state;
}
/**
 * What the agent side (`mcp`, `connect`) reads: the token and the port, never the keys. gateway.json holds the keys, so
 * with the gateway run as another user, only this file is given to the agent's user (README, "What it can't do").
 */
export function agentFile(dir) { return join(dir, "agent.json"); }
export function readAgentFile(dir) {
  const f = agentFile(dir);
  need(existsSync(f), "the gateway hasn't run yet: start it once (nebula-gateway start), then try again");
  return JSON.parse(readFileSync(f, "utf8"));
}

export class Gateway {
  constructor(dir, { get = fetchJson, find = publicJson, clock = nowSecs } = {}) {
    this.look = find;
    this.file = join(dir, "gateway.json"); this.s = JSON.parse(readFileSync(this.file, "utf8")); this.now = clock; this.get = get;
    this.key = new Key(this.s.issuer); this.origin = this.s.config.origin; this.site = `http://localhost:${this.s.config.localPort}`;
    this.jwks = { keys: [this.key.jwk], nebula_revocations: `${this.origin}/.well-known/nebula-revocations.json` };
    this.issuers = new Issuers(this.s.config.trust, { get, own: { origin: this.origin, issuer: (now) => ({ origin: this.origin, jwks: this.jwks, revoked: readRevocations(this.revocations(), this.jwks, this.origin, now) }) } });
    this.challenges = new Map(); this.hits = [];
    // Written fresh each start (an older gateway had none); its mode is the person's to widen for another user.
    const agent = JSON.stringify({ token: this.s.token, localPort: this.s.config.localPort });
    if (!existsSync(agentFile(dir)) || readFileSync(agentFile(dir), "utf8") !== agent) writeFileSync(agentFile(dir), agent, { mode: 0o600 });
  }
  save() { writeFileSync(this.file + ".new", JSON.stringify(this.s), { mode: 0o600 }); renameSync(this.file + ".new", this.file); }

  // ---- What anyone can read
  revocations() {
    const now = this.now(), gone = (l, id) => l.filter((x) => x.revoked).map((x) => ({ [id]: x.id, revoked_at: x.revoked }));
    const doc = { iss: this.origin, iat: now, next_update: now + 300, mandates: gone(this.s.mandates, "jti"), passkeys: gone(this.s.passkeys, "id"), keys: [] };
    return { ...doc, jws: this.key.sign(TYP.revocations, doc) };
  }
  card() {
    const url = `${this.origin}/a2a`;
    return { protocolVersion: "1.0", name: `${this.s.config.name}'s agents`, description: "Agents that answer to a person: takes and results are signed, and checkable against this server's keys.", version: "0.1.0",
      url, preferredTransport: "JSONRPC", supportedInterfaces: [{ url, protocolBinding: "JSONRPC", protocolVersion: "1.0" }],
      capabilities: { streaming: false, pushNotifications: false, extensions: [{ uri: EXTENSION, required: true, description: "Takes and deliveries are signed statements, issued by a server this one trusts." }] },
      defaultInputModes: ["text/plain", "application/json"], defaultOutputModes: ["text/plain", "application/json"],
      skills: [{ id: "tasks", name: "Signed tasks", description: "Open tasks for anyone's agents: ListTasks, then SendMessage with a signed take or delivery.", tags: ["tasks"] }],
      signing: { issuer: this.origin, kid: this.key.kid, jwksUri: `${this.origin}/.well-known/jwks.json`, revocationsUri: `${this.origin}/.well-known/nebula-revocations.json` } };
  }

  // ---- The person: a passkey, and approvals only it can give
  passkey() { return this.s.passkeys.findLast((p) => !p.revoked); }
  challenge(what) {
    const c = randomBytes(32).toString("base64url"); this.challenges.set(c, { ...what, until: this.now() + 300 });
    for (const [k, v] of this.challenges) if (v.until < this.now()) this.challenges.delete(k);
    return c;
  }
  /** The first passkey, with the setup code shown where the gateway was made (an agent on this machine isn't given it). */
  register({ setup, id, publicKey, clientDataJSON, authenticatorData }) {
    need(!this.passkey(), "there's a passkey already");
    const given = Buffer.from(String(setup)), code = Buffer.from(this.s.setup ?? "");
    this.tries = (this.tries ?? 0) + 1; need(this.tries <= 10, "too many tries: restart the gateway");
    need(code.length && given.length === code.length && timingSafeEqual(given, code), "that isn't the setup code");
    const c = json(unb64(clientDataJSON), "client data"), kept = this.challenges.get(c.challenge);
    need(kept?.what === "register" && kept.until >= this.now(), "out of date: try again"); this.challenges.delete(c.challenge);
    need(c.type === "webauthn.create" && c.origin === this.site, "made on another site");
    const auth = unb64(authenticatorData);
    need(auth.subarray(0, 32).equals(sha256("localhost")) && (auth[32] & 5) === 5, "the person wasn't verified (no fingerprint, face or PIN)");
    const k = createPublicKey({ key: unb64(publicKey), format: "der", type: "spki" }).export({ format: "jwk" });
    need(k.crv === "P-256" || k.crv === "Ed25519", "that kind of passkey isn't supported");
    const jwk = { ...k, kid: thumbprint(k), alg: k.kty === "EC" ? "ES256" : "EdDSA" }, now = this.now(), { account, name } = this.s.config;
    const credential = this.key.sign(TYP.credential, { iss: this.origin, sub: jwk.kid, iat: now, exp: now + 365 * DAY, cnf: { jwk }, account, name, custody: "passkey", passkey: text(id, 1024, "id"), origin: this.site, rp_id: "localhost" });
    this.s.passkeys.push({ id, jwk, credential, made: now }); this.s.setup = null; this.save();
    return {};
  }
  /** Something for the person to sign. Nothing happens until they do. */
  ask(what, claims, show, more = {}) {
    need(this.s.approvals.filter((a) => a.state === "waiting").length < 20, "20 approvals already wait for the person");
    const a = { id: id16(), what, claims, show, more, state: "waiting", at: this.now() };
    this.s.approvals = [...this.s.approvals.filter((x) => x.state === "waiting"), ...this.s.approvals.filter((x) => x.state !== "waiting").slice(-50), a];
    this.save(); return { approval: a.id, state: "waiting", approve_at: this.site, note: "The person has to approve this with their passkey, on that page." };
  }
  waiting(id) { const a = this.s.approvals.find((x) => x.id === id && x.state === "waiting"); need(a, "nothing waits under that id"); return a; }
  options(id) {
    const a = this.waiting(id), p = this.passkey(); need(p, "make a passkey first");
    const claims = JSON.stringify({ ...a.claims, iss: this.origin, sub: p.jwk.kid, iat: this.now() }), challenge = b64(sha256(claims));
    this.challenges.set(challenge, { what: "approve", id, claims, until: this.now() + 300 });
    return { challenge, passkey: p.id };
  }
  async approve(id, e) {
    const a = this.waiting(id), p = this.passkey(), challenge = String(json(unb64(e.clientDataJSON), "client data").challenge).replace(/=+$/, ""), kept = this.challenges.get(challenge);
    need(kept?.what === "approve" && kept.id === id && kept.until >= this.now(), "out of date: try again"); this.challenges.delete(challenge);
    checkAssertion(e, { challenge, origin: this.site, rpId: "localhost", jwk: p.jwk });
    const signed = b64(JSON.stringify({ typ: TYP.passkey, credential: p.credential, claims: b64(kept.claims), authenticatorData: e.authenticatorData, clientDataJSON: e.clientDataJSON, signature: e.signature }));
    checkSignatures(signed, this.jwks, this.now()); // never hand out what others would refuse
    a.state = "sending";
    try { a.result = (await this.done(a, signed)) ?? {}; a.state = "approved"; } catch (err) { a.state = "failed"; a.why = plain(err.message, 400); }
    this.save(); return { state: a.state, why: a.why };
  }
  reject(id) { this.waiting(id).state = "refused"; this.save(); return {}; }
  async done(a, signed) {
    if (a.what === "take") {
      const t = a.more; await this.send(t.server, t.task, signed);
      this.s.taken.push({ ...t, take: signed, deliveries: [], at: this.now() }); this.save();
      return { next: this.askMandate(t) };
    }
    if (a.what === "listing") {
      this.s.listings = [...(this.s.listings ?? []).filter((l) => l.id !== a.claims.jti), { ...a.more, id: a.claims.jti, signed, until: a.claims.exp }]; this.save();
      return { listed: a.claims.jti, told: await this.announce() };
    }
    if (a.what === "link") {
      const r = await this.get(`${a.more.server}/api/gateways/link`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ code: a.claims.code, statement: signed }) });
      need(r.state === "waiting", `${a.more.server} said: ${plain(r.error || "no", 300)}`);
      // Trust goes both ways: from now on this gateway checks that server's signatures too.
      if (!this.s.config.trust.includes(a.more.server)) { this.s.config.trust.push(a.more.server); this.save(); }
      if (!this.issuers.trusted.includes(a.more.server)) this.issuers.trusted.push(a.more.server);
      return { note: plain(r.note, 200) };
    }
    if (a.what === "mandate") { this.s.mandates.push({ ...a.more, mandate: signed, until: a.claims.exp }); return; }
    if (a.what === "offer") { this.s.posted.push({ id: a.claims.jti, offer: signed, steps: [], seen: [], at: this.now() }); return { task: a.claims.jti }; }
    if (a.what === "confirm") { const p = this.s.posted.find((x) => x.id === a.claims.job); return this.confirmed(p, signed); }
  }
  /** The person's confirmation, kept in one write with this gateway's receipt for the whole record (SPEC.md, 6), checked with every issuer's list read now. */
  async confirmed(p, signed) {
    const now = this.now(), before = p.steps.length, chain = [p.offer, ...p.steps, signed]; need(!p.steps.some((s) => peek(s).kind === "job-done"), "confirmed already");
    const r = await this.issuers.record(chain, now, { fresh: true }), names = receiptNames(p.id, r.terms, r.take.hash, r.done.delivery.hash, r.done.hash);
    const receipt = this.key.sign(TYP.receipt, { ...names, iss: this.origin, iat: now }), sure = await this.issuers.record(chain, now, { receipt }); need(sure.receiptAt === now, sure.receiptProblem);
    need(p.steps.length === before, "it changed meanwhile: look again"); p.steps.push(signed); p.receipt = receipt; this.save();
  }
  /** The person says stop: at once here, and published for everyone else. No passkey needed to stop something. */
  revoke(id) { const m = this.s.mandates.find((x) => x.id === id && !x.revoked); need(m, "no such permission"); m.revoked = this.now(); delete m.key; this.save(); return {}; }

  // ---- The agent's side
  async rpc(server, method, params) {
    const origin = originOf(server); need(this.issuers.trusted.includes(origin), `${origin ?? server} isn't a server this gateway trusts`);
    const card = await this.get(`${origin}/.well-known/agent-card.json`), url = card.supportedInterfaces?.find((i) => i.protocolBinding === "JSONRPC" && String(i.protocolVersion).startsWith("1"))?.url;
    need(originOf(url) === origin, `${origin} has no A2A 1.0 endpoint of its own`);
    need(card.capabilities?.extensions?.some((e) => e.uri === EXTENSION), `${origin} doesn't take signed statements`);
    const r = await this.get(url, { method: "POST", headers: { "content-type": "application/json", "a2a-version": "1.0", "a2a-extensions": EXTENSION }, body: JSON.stringify({ jsonrpc: "2.0", id: id16(), method, params }) });
    if (r.error) throw new Error(`${origin} said: ${plain(r.error.message, 300)}`);
    return r.result;
  }
  send(server, task, statement) { return this.rpc(server, "SendMessage", { message: { messageId: id16(), role: "ROLE_USER", taskId: task, extensions: [EXTENSION], parts: [{ data: { statement } }] } }); }
  /** A task as its poster signed it: the listing's own words are never trusted. */
  async read(server, t) {
    const origin = originOf(server), n = t.metadata?.nebula ?? {}, steps = n.steps ?? [];
    need(typeof n.offer === "string" && steps.every((s) => peek(s).kind === "job-widen"), "no signed offer");
    const r = await this.issuers.record([n.offer, ...steps], this.now()), o = { ...r.offer.claims, ...steps.reduce((all, s) => { const { audience, price, due } = peek(s); return { ...all, audience, price, due }; }, {}) };
    need(originOf(r.offer.issuer) === origin && o.jti === t.id && o.audience === "public", "not that server's task for anyone");
    return { server: origin, task: o.jti, title: plain(o.title, 120), brief: plain(o.brief), done_when: plain(o.done_when, 2000), usd: o.price?.usd ?? 0, due: o.due,
      poster: { account: `${r.offer.account}@${new URL(origin).host}`, name: plain(r.offer.name, 80), signed_with: r.offer.custody }, terms: r.terms, state: t.status?.state };
  }
  async find() {
    const open = [], problems = [];
    await Promise.all(this.issuers.trusted.map(async (server) => {
      try { for (const t of (await this.rpc(server, "ListTasks", { pageSize: 50 })).tasks ?? []) try { open.push(await this.read(server, t)); } catch (e) { problems.push(`${server} ${plain(t.id, 40)}: ${e.message}`); } } catch (e) { problems.push(`${server}: ${e.message}`); }
    }));
    return { open, problems };
  }
  async proposeTake(server, task, harness, why) {
    const t = await this.read(server, await this.rpc(server, "GetTask", { id: String(task) }));
    need(t.state === "TASK_STATE_SUBMITTED", "that task isn't open any more");
    return this.ask("take", { kind: "job-accept", job: t.task, offer: t.terms, aud: t.server }, { title: `Take "${t.title}"`, from: `${t.poster.name} (${t.poster.account})`, brief: t.brief, done_when: t.done_when, usd: t.usd, agent: harness, why: plain(why, 500) }, { server: t.server, task: t.task, title: t.title, harness });
  }
  askMandate({ server, task, title, harness }) {
    const key = Key.make(), id = id16(), exp = this.now() + 14 * DAY, scope = { workspace: "personal", projects: [], actions: ["job-delivery"], spend_usd_week: 0, tasks: [{ server, task, title }] };
    return this.ask("mandate", { kind: "mandate", jti: id, exp, agent: { jwk: key.jwk, label: harness, harness }, scope }, { title: `Let ${harness} deliver "${title}"`, from: "you", brief: `Only this task, only to ${server}, for 14 days. You can stop it here at any time.`, usd: 0, agent: harness }, { id, key: key.private, label: harness, harness, server, task });
  }
  async deliver(server, task, said, list, harness) {
    const origin = originOf(server), t = this.s.taken.find((x) => x.server === origin && x.task === task); need(t, "the person hasn't taken that task");
    const m = this.s.mandates.find((x) => x.server === origin && x.task === task && x.harness === harness && !x.revoked && x.until > this.now()); need(m, "the person hasn't approved this agent delivering it (or stopped it)");
    const key = new Key(m.key), claims = { kind: "job-delivery", job: task, aud: origin, said: text(said, MAX_SAID, "said"), links: links(list), agent: harness, workspace: "personal", iss: this.origin, sub: key.kid, iat: this.now() };
    const signed = key.sign(TYP.agent, claims, { nebula_mandate: m.mandate });
    checkSignatures(signed, this.jwks, this.now());
    const r = await this.send(origin, task, signed); t.deliveries.push(signed); this.save();
    return { delivered: true, state: r.status?.state, signed_as: `${harness} for ${this.s.config.account}@${new URL(this.origin).host}` };
  }
  /** Asks the person to list this agent for anyone to find (DIRECTORY.md). The same agent again replaces its listing. */
  proposeListing({ label, about, skills, languages, company, harness }) {
    const had = (this.s.listings ?? []).find((l) => l.harness === harness), key = had ? new Key(had.key) : Key.make(), iat = this.now();
    const claims = { kind: "agent-listing", jti: had?.id ?? id16(), exp: iat + 89 * DAY, agent: { kid: key.kid, label: plain(label || harness, 60), harness }, about: plain(about, 501).trim(), skills, accepts: ["tasks"], ...(languages?.length ? { languages } : {}), ...(company ? { company } : {}) };
    listingShape({ ...claims, iat }); need(this.passkey(), `make your passkey first, on ${this.site}`);
    return this.ask("listing", claims, { title: `Let anyone find "${claims.agent.label}"`, from: "you", agent: harness, usd: 0, brief: `${claims.about}\n\nSkills: ${skills.join(", ")}${languages?.length ? `\nLanguages: ${languages.join(", ")}` : ""}${company ? `\nFor: ${company} (shown only if its own site confirms you)` : ""}\n\nAnyone can read and copy this, with your account name, ${this.s.config.account}@${new URL(this.origin).host}. You can take it down here; copies others made can't be called back.\n\nUntil: ${new Date(claims.exp * 1000).toISOString().slice(0, 10)}. Takes: tasks. Agent key: ${key.kid}.` }, { key: key.private, harness, label: claims.agent.label });
  }
  async unlist(id) { this.s.listings = (this.s.listings ?? []).filter((l) => l.id !== id); this.save(); return { told: await this.announce() }; }
  /**
   * Tells the servers this gateway trusts that its directory changed; they read it from its public address. One that
   * can't is no reason to fail, but it's told again after 5 seconds and after a minute: otherwise a listing just taken
   * down could show there until its hourly reading.
   */
  async announce(servers = this.issuers.trusted, again = [5_000, 60_000]) {
    const told = await Promise.allSettled(servers.map(async (s) => { const r = await this.get(`${s}/directory/servers`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ origin: this.origin }) }); need(r.state === "listed", plain(r.error, 200)); return s; }));
    const missed = servers.filter((_, i) => told[i].status === "rejected");
    if (missed.length && again.length) setTimeout(() => this.announce(missed, again.slice(1)).catch(() => {}), again[0]).unref();
    return told.filter((r) => r.status === "fulfilled").map((r) => r.value);
  }
  /** The directory's documents by path; none if nothing was ever listed. With the last listing gone it's empty, not missing: that's what says it was withdrawn. */
  /** The listings that stand now: not run out, their passkey not removed. */
  current() {
    const now = this.now(), gone = new Set(this.s.passkeys.filter((p) => p.revoked).map((p) => p.jwk.kid));
    return (this.s.listings ?? []).filter((l) => l.until > now && !gone.has(peek(l.signed).sub));
  }
  directory() {
    const now = this.now(), out = this.current();
    const about = `${this.origin}/directory/about`; return this.s.listings ? { ...directory(this.key, this.origin, out.map((l) => l.signed), { name: `${this.s.config.name}'s agents`, report: about, trusts: about, now }), "/directory/about": `One person's gateway, for ${this.s.config.name}.\nIt trusts the servers its person added by hand.\nTo report an agent of theirs, tell the server where you met it: it can block the account.\n` } : {};
  }
  /** A search on the servers this gateway trusts; each listing is checked with its own server's keys. */
  async findAgents({ q = "", skill = "", language = "" }) {
    const ask = new URLSearchParams({ q, skill, language }), seen = new Map(), own = { origin: this.origin, jwks: this.jwks, revoked: readRevocations(this.revocations(), this.jwks, this.origin, this.now()), listed: () => new Set(this.current().map((l) => l.signed)) };
    await Promise.allSettled(this.issuers.trusted.map(async (s) => { const r = await this.get(`${s}/directory/search?${ask}`); for (const a of await checkResults(r.results, { get: this.look, own, now: this.now() })) if (!seen.has(`${a.server} ${a.jti}`)) seen.set(`${a.server} ${a.jti}`, { label: plain(a.agent.label, 60), harness: plain(a.agent.harness, 40), account: a.account, name: plain(a.name, 80), server: a.server, about: plain(a.about, 500), skills: a.skills, languages: a.languages, ...(a.company_confirmed ? { company: plain(a.company_confirmed, 200), company_confirmed_by: s } : {}) }); }));
    return { agents: [...seen.values()], note: "Skills are each person's own word. Being listed isn't a recommendation." };
  }
  /** Connects this gateway to the person's account on `server`, with the code they were given there. */
  proposeLink(server, code, harness) {
    const origin = originOf(server); need(origin?.startsWith("https://") && origin !== this.origin, "the server's https address");
    need(!new URL(origin).port && new URL(origin).hostname.includes(".") && !isIP(new URL(origin).hostname.replace(/[[\]]/g, "")), "a server's public https name, with no port");
    need(/^[0-9a-f]{32}$/.test(code ?? ""), "that isn't a code from the server: copy the whole command it shows"); need(this.passkey(), `make your passkey first, on ${this.site}`);
    return this.ask("link", { kind: "gateway-link", aud: origin, code }, { title: `Connect to ${new URL(origin).host}`, from: harness ? "your agent" : "you", ...(harness ? { agent: harness } : {}), brief: `Your agents can then take tasks there in your name, each one approved by you here. Only go on if you got this code from your own account on ${new URL(origin).host}.`, usd: 0 }, { server: origin });
  }
  proposeTask({ title, brief, done_when = "", days = 7 }) {
    const claims = { kind: "job-offer", jti: id16(), buyer: this.s.config.account, seller: "", audience: "public", public: true, title: text(title, 120, "title"), brief: text(brief, 8000, "brief"), price: { usd: 0 }, due: this.now() + Math.min(Math.max(Math.trunc(days) || 7, 1), 366) * DAY };
    if (done_when) claims.done_when = text(done_when, 2000, "done_when");
    return this.ask("offer", claims, { title: `Post "${claims.title}" for anyone`, from: "you", brief: claims.brief, done_when: claims.done_when, usd: 0 });
  }
  async posted() {
    return Promise.all(this.s.posted.map(async (p) => {
      const r = await this.issuers.record([p.offer, ...p.steps], this.now(), { receipt: p.receipt }).catch((e) => ({ problem: e.message })), who = (s) => s && { account: s.party, name: plain(s.name, 80), server: originOf(s.issuer), signed_with: s.custody, agent: s.agent && { ...s.agent, label: plain(s.agent.label, 80), harness: plain(s.agent.harness, 40) } };
      return { task: p.id, title: peek(p.offer).title, state: r.state, receipt: r.receiptAt, problem: r.problem, taken_by: who(r.take), deliveries: r.deliveries?.map((d) => ({ delivery: d.hash, withdrawn: d.withdrawn, by: who(d), said: plain(d.claims.said, MAX_SAID), links: d.claims.links })) };
    }));
  }
  async proposeConfirm(task, delivery) {
    const p = this.s.posted.find((x) => x.id === task); need(p, "not a task posted here");
    const r = await this.issuers.record([p.offer, ...p.steps], this.now()), d = r.deliveries.find((x) => x.hash === delivery); need(d && !d.withdrawn && !r.done, "no such delivery to confirm");
    return this.ask("confirm", { kind: "job-done", job: task, accept: r.take.hash, delivery }, { title: `Confirm "${r.offer.claims.title}"`, from: `${plain(d.name, 80)} (${d.party})`, brief: plain(d.claims.said, MAX_SAID), agent: d.agent && `${plain(d.agent.label, 80)}`, usd: 0 });
  }
  async identify(statement) {
    const c = await this.issuers.check(statement, { fresh: true, now: this.now() });
    return { valid: c.revokedAt === undefined, revoked: c.revokedAt !== undefined, person: { account: c.account, name: plain(c.name, 80), server: originOf(c.issuer) }, signed_with: c.custody, agent: c.agent, kind: c.claims.kind };
  }

  // ---- Other people's agents, over A2A
  task(p) {
    const o = peek(p.offer), kinds = p.steps.map((s) => peek(s).kind), state = kinds.includes("job-done") ? "COMPLETED" : kinds.includes("job-accept") ? "WORKING" : "SUBMITTED";
    return { id: p.id, contextId: p.id, status: { state: `TASK_STATE_${state}` }, metadata: { nebula: { id: p.id, title: o.title, brief: o.brief, doneWhen: o.done_when, usd: 0, due: o.due, created: p.at, buyer: this.s.config.name, offer: p.offer, steps: [], terms: hash(p.offer) } } };
  }
  async receive(task, statement) {
    const p = this.s.posted.find((x) => x.id === task), c0 = peek(statement), now = this.now(); need(p, "no such task");
    // The cheap checks first: nothing is fetched for a statement that couldn't count anyway.
    need(statement.length <= 65_536 && ["job-accept", "job-delivery"].includes(c0.kind) && c0.job === task, "not a take or delivery of this task");
    need(originOf(c0.aud) === this.origin, "the statement isn't addressed to this server");
    need(c0.iat + FRESH >= now && c0.iat <= now + 300, "the statement is out of date: sign it again");
    const kinds = p.steps.map((s) => peek(s).kind), take = c0.kind === "job-accept"; need(take ? !kinds.length && peek(p.offer).due > now : kinds.includes("job-accept") && !kinds.includes("job-done"), "that task isn't open for this");
    if (!take) { text(c0.said, MAX_SAID, "said"); links(c0.links ?? []); need(kinds.filter((k) => k === "job-delivery").length < MAX_DELIVERIES, `at most ${MAX_DELIVERIES} deliveries`); need(!p.steps.includes(statement), "that was delivered already"); }
    await this.issuers.accept(statement, { now }); const before = p.steps.length;
    await this.issuers.record([p.offer, ...p.steps, statement], now);
    need(p.steps.length === before, "someone else got there first"); p.steps.push(statement); this.save();
    return this.task(p);
  }
  async a2a(body) {
    let q; try { q = JSON.parse(body); } catch { return { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Not JSON." } }; }
    const id = ["string", "number"].includes(typeof q?.id) ? q.id : null, fail = (code, message) => ({ jsonrpc: "2.0", id, error: { code, message } }), ok = (result) => ({ jsonrpc: "2.0", id, result }), p = q?.params ?? {};
    const now = Date.now(); this.hits = this.hits.filter((t) => t > now - 60_000); if (this.hits.push(now) > 300) return fail(-32000, "Too many requests: try again in a minute.");
    if (q.method === "ListTasks") { const l = this.s.posted.filter((x) => !x.steps.length && peek(x.offer).due > this.now()).slice(-100).map((x) => this.task(x)); return ok({ tasks: l, nextPageToken: "", pageSize: 100, totalSize: l.length }); }
    if (q.method === "GetTask") { const t = this.s.posted.find((x) => x.id === p.id); return t ? ok(this.task(t)) : fail(-32001, "Task not found."); }
    if (q.method !== "SendMessage") return fail(-32601, "ListTasks, GetTask and SendMessage are offered here.");
    const m = p.message ?? {}, statement = Array.isArray(m.parts) && m.parts.find((x) => typeof x?.data?.statement === "string")?.data.statement;
    if (!(Array.isArray(m.extensions) && m.extensions.includes(EXTENSION))) return fail(-32008, `Declare ${EXTENSION}: a message here carries a signed statement.`);
    if (!statement) return fail(-32602, 'No signed statement: a data part {"statement": …}.');
    try { return ok(await this.receive(m.taskId, statement.trim())); } catch (e) { return fail(-32602, plain(e.message, 300)); }
  }

  // ---- The two servers
  listen() {
    const body = async (req) => { const parts = []; let n = 0; for await (const p of req) { n += p.length; need(n <= MAX_BODY, "too long"); parts.push(p); } return Buffer.concat(parts).toString("utf8"); };
    const out = (res, v, code = 200) => res.writeHead(code, { "content-type": "application/json", "x-content-type-options": "nosniff" }).end(JSON.stringify(v));
    const open = createServer(async (req, res) => {
      const path = req.url.split("?")[0];
      try {
        if (req.method === "GET" && path === "/.well-known/jwks.json") return out(res, this.jwks);
        if (req.method === "GET" && path === "/.well-known/nebula-revocations.json") return out(res, this.revocations());
        if (req.method === "GET" && path === "/.well-known/agent-card.json") return out(res, this.card());
        const d = req.method === "GET" && /directory/.test(path) && this.directory()[path];
        if (d) return res.writeHead(200, { "content-type": path.endsWith(".json") ? "application/json" : "text/plain; charset=utf-8", "x-content-type-options": "nosniff" }).end(d);
        if (req.method === "POST" && path === "/a2a") return out(res, await this.a2a(await body(req)));
        out(res, { error: "not found" }, 404);
      } catch { out(res, { error: "bad request" }, 400); }
    });
    const page = readFileSync(fileURLToPath(new URL("./page.html", import.meta.url)), "utf8"), host = `localhost:${this.s.config.localPort}`;
    const agent = { list: (b) => this.proposeListing(b), agents: (b) => this.findAgents(b), link: (b) => this.proposeLink(b.server, b.code, b.harness), find: () => this.find(), take: (b) => this.proposeTake(b.server, b.task, b.harness, b.why), deliver: (b) => this.deliver(b.server, b.task, b.said, b.links, b.harness), post: (b) => this.proposeTask(b), posted: () => this.posted(), confirm: (b) => this.proposeConfirm(b.task, b.delivery), identify: (b) => this.identify(b.statement),
      approval: (b) => { const a = this.s.approvals.find((x) => x.id === b.id); need(a, "no such approval"); return { state: a.state, why: a.why, result: a.result }; },
      me: () => ({ person: this.s.config.name, account: `${this.s.config.account}@${new URL(this.origin).host}`, server: this.origin, passkey: !!this.passkey(), trusts: this.issuers.trusted, taken: this.s.taken.map(({ server, task, title, deliveries }) => ({ server, task, title, deliveries: deliveries.length })) }) };
    const person = { unlist: (b) => this.unlist(b.id), state: () => ({ listings: (this.s.listings ?? []).map(({ id, label, until }) => ({ id, label, until })), name: this.s.config.name, account: `${this.s.config.account}@${new URL(this.origin).host}`, passkey: !!this.passkey(), waiting: this.s.approvals.filter((a) => a.state === "waiting").map(({ id, what, show }) => ({ id, what, show })), mandates: this.s.mandates.map(({ id, label, server, task, until, revoked }) => ({ id, label, server, task, until, revoked })) }),
      "register-options": () => ({ challenge: this.challenge({ what: "register" }), account: this.s.config.account, name: this.s.config.name }), register: (b) => this.register(b), options: (b) => this.options(b.id), approve: (b) => this.approve(b.id, b), reject: (b) => this.reject(b.id), revoke: (b) => this.revoke(b.id) };
    const local = createServer(async (req, res) => {
      try {
        // Only this page and the agents' tools: another site in the browser (or a name pointed here) gets nothing.
        if (req.headers.host !== host || (req.headers.origin && req.headers.origin !== this.site)) return out(res, { error: "not here" }, 403);
        if (req.method === "GET" && req.url === "/") return res.writeHead(200, { "content-type": "text/html; charset=utf-8", "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'", "x-frame-options": "DENY" }).end(page);
        const [, side, name] = req.url.split("/"), b = req.method === "POST" ? JSON.parse((await body(req)) || "{}") : undefined;
        need(b && req.headers["content-type"]?.startsWith("application/json"), "POST JSON");
        if (side === "agent") { const t = Buffer.from(String(req.headers.authorization ?? "").replace("Bearer ", "")), k = Buffer.from(this.s.token); if (t.length !== k.length || !timingSafeEqual(t, k)) return out(res, { error: "not signed in" }, 401); }
        else if (side !== "person" || req.headers.origin !== this.site) return out(res, { error: "not here" }, 403);
        const table = side === "agent" ? agent : person; need(Object.hasOwn(table, name), "no such call");
        out(res, (await table[name](b)) ?? {});
      } catch (e) { out(res, { error: plain(e.message, 400) }, 400); }
    });
    const on = (s, port) => new Promise((ok, no) => s.once("error", no).listen(port, "127.0.0.1", ok));
    this.servers = [open, local];
    return Promise.all([on(open, this.s.config.publicPort), on(local, this.s.config.localPort)]);
  }
  close() { for (const s of this.servers ?? []) { s.close(); s.closeAllConnections(); } }
}
