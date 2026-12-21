import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Gateway, init } from "../src/gateway.js";
import { Key, b64, hash } from "../src/jose.js";
import { Issuers, TYP, peek } from "../src/verify.js";
import { Device } from "./person.js";

const A = "https://ada.example", B = "https://bob.example", STRANGER = "https://evil.example";
/** Two gateways on a pretend internet. */
function world(t, trust = {}) {
  const net = {}, clock = { t: 1_800_000_000 }, fetched = [];
  const get = async (url, i) => { fetched.push(url); const u = new URL(url), g = net[u.origin]; if (!g) throw new Error("unreachable"); if (g.down) throw new Error("unreachable");
    const r = u.pathname === "/a2a" ? await g.a2a(i.body) : u.pathname.endsWith("jwks.json") ? g.jwks : u.pathname.endsWith("revocations.json") ? g.revocations() : g.card(); return JSON.parse(JSON.stringify(r)); };
  const make = (account, url, port) => { const dir = mkdtempSync(join(tmpdir(), "gw-")); t.after(() => rmSync(dir, { recursive: true, force: true }));
    init(dir, { account, url, trust: trust[url] ?? [A, B].filter((x) => x !== url), localPort: port }); const g = new Gateway(dir, { get, clock: () => clock.t }); g.dir = dir;
    const d = new Device(g.site); g.register({ setup: g.s.setup, ...d.create(g.challenge({ what: "register" })) }); g.device = d; net[url] = g; return g; };
  const yes = async (g, a, flags) => { const o = g.options(a.approval ?? a), r = await g.approve(a.approval ?? a, g.device.get(o.challenge, flags)); return { ...r, result: g.s.approvals.find((x) => x.id === (a.approval ?? a)).result }; };
  return { net, clock, fetched, get, yes, ada: make("ada", A, 1), bob: make("bob", B, 2) };
}
async function taken(w) {
  const { result: { task } } = await w.yes(w.ada, w.ada.proposeTask({ title: "A haiku", brief: "About HTTP" }));
  const r = await w.yes(w.bob, await w.bob.proposeTake(A, task, "claude-code", "fun")); assert.equal(r.state, "approved", r.why);
  assert.equal((await w.yes(w.bob, r.result.next)).state, "approved"); return task;
}
const steps = (w) => [w.ada.s.posted[0].offer, ...w.ada.s.posted[0].steps];

test("a task goes from one gateway to another and back, and the poster sees which agent did it for whom", async (t) => {
  const w = world(t), task = await taken(w);
  await w.bob.deliver(A, task, "GET, then POST", [], "claude-code");
  const [p] = await w.ada.posted(), d = p.deliveries[0];
  assert.equal(d.by.account, "bob@bob.example"); assert.equal(d.by.agent.harness, "claude-code"); assert.equal(d.by.agent.approvedWith, "passkey");
  assert.equal((await w.yes(w.ada, await w.ada.proposeConfirm(task, d.delivery))).state, "approved");
  assert.equal((await new Issuers([A, B], { get: w.get }).record(steps(w), w.clock.t)).state, "done", "anyone checks it with public information");
});
test("nothing is signed without the person: no passkey tap, not verified, another's device, or a challenge used twice", async (t) => {
  const w = world(t), a = w.ada.proposeTask({ title: "x", brief: "y" });
  await assert.rejects(w.yes(w.ada, a, 1), /wasn't verified/);
  const o = w.ada.options(a.approval); await assert.rejects(w.ada.approve(a.approval, new Device(w.ada.site).get(o.challenge)), /doesn't check out/);
  const o2 = w.ada.options(a.approval), e = w.ada.device.get(o2.challenge); await w.ada.approve(a.approval, e); await assert.rejects(w.ada.approve(a.approval, e), /nothing waits/);
  assert.throws(() => w.ada.register({ setup: "", ...w.ada.device.create("x") }), /already/);
});
test("connecting to a server takes its code and the person's passkey, and only then is it trusted", async (t) => {
  const w = world(t, { [B]: [] }), code = "a".repeat(32), sent = []; let answer = { error: "That code isn't good any more" };
  w.bob.get = async (url, i) => { sent.push([url, JSON.parse(i.body)]); return answer; };
  assert.throws(() => w.bob.proposeLink(A, "123"), /isn't a code/); assert.throws(() => w.bob.proposeLink("http://ada.example", code), /https/); assert.throws(() => w.bob.proposeLink(B, code), /https/);
  let r = await w.yes(w.bob, w.bob.proposeLink(A, code)); assert.equal(r.state, "failed"); assert.match(r.why, /isn't good/); assert.deepEqual(w.bob.s.config.trust, [], "refused there: not trusted here");
  answer = { state: "waiting", note: "Now connect it" }; const a = w.bob.proposeLink(A, code); assert.equal(sent.length, 1, "nothing leaves before the person approves");
  r = await w.yes(w.bob, a); assert.equal(r.state, "approved", r.why); assert.deepEqual(w.bob.s.config.trust, [A]); assert.deepEqual(w.bob.issuers.trusted, [A]);
  const [url, { code: said, statement }] = sent[1]; assert.equal(url, `${A}/api/gateways/link`); assert.equal(said, code);
  const c = await new Issuers([B], { get: w.get }).accept(statement, { now: w.clock.t }); assert.equal(c.custody, "passkey"); assert.equal(c.claims.kind, "gateway-link"); assert.equal(c.claims.aud, A); assert.equal(c.claims.code, code);
});
test("the first passkey needs the setup code", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "gw-")); t.after(() => rmSync(dir, { recursive: true, force: true })); init(dir, { account: "eve", url: A });
  assert.equal(statSync(join(dir, "gateway.json")).mode & 0o777, 0o600);
  const g = new Gateway(dir), d = new Device(g.site); assert.throws(() => g.register({ setup: "guess", ...d.create(g.challenge({ what: "register" })) }), /setup code/);
});
test("an agent can't take, confirm, or deliver what it wasn't approved for", async (t) => {
  const w = world(t), task = await taken(w), m = w.bob.s.mandates[0], key = new Key(m.key);
  const signed = (c) => key.sign(TYP.agent, { iss: B, sub: key.kid, iat: w.clock.t, aud: A, job: task, agent: "claude-code", workspace: "personal", ...c }, { nebula_mandate: m.mandate });
  await assert.rejects(w.ada.issuers.accept(signed({ kind: "job-done" }), { now: w.clock.t }), /person's own/);
  await assert.rejects(w.ada.issuers.accept(signed({ kind: "job-accept" }), { now: w.clock.t }), /person's own/);
  await assert.rejects(w.ada.issuers.accept(signed({ kind: "job-delivery", job: "0".repeat(16) }), { now: w.clock.t }), /doesn't cover that task/);
  await assert.rejects(w.ada.issuers.accept(signed({ kind: "job-delivery", agent: "codex" }), { now: w.clock.t }), /another agent/);
  await assert.rejects(w.bob.deliver(A, task, "hi", [], "codex"), /hasn't approved this agent/);
  const s = signed({ kind: "job-delivery", said: "ok" }).split("."), c = JSON.parse(Buffer.from(s[1], "base64url")); s[1] = b64({ ...c, said: "pay me" });
  await assert.rejects(w.ada.receive(task, s.join(".")), /doesn't check out/);
  w.clock.t += 15 * 86_400; await assert.rejects(w.bob.deliver(A, task, "late", [], "claude-code"), /hasn't approved/);
});
test("a stopped agent is refused at once by a server that checked it a moment ago", async (t) => {
  const w = world(t), task = await taken(w), m = { ...w.bob.s.mandates[0] }, key = new Key(m.key);
  await w.bob.deliver(A, task, "first", [], "claude-code"); w.clock.t += 1; w.bob.revoke(m.id);
  const s = key.sign(TYP.agent, { iss: B, sub: key.kid, iat: w.clock.t, aud: A, job: task, agent: "claude-code", kind: "job-delivery", said: "after" }, { nebula_mandate: m.mandate });
  await assert.rejects(w.ada.receive(task, s), /revoked/);
  w.bob.down = true; await assert.rejects(w.ada.receive(task, s), /unreachable/, "no list, no work accepted");
});
test("stopping an agent later doesn't spoil finished work, but unconfirmed work is withdrawn", async (t) => {
  const w = world(t), task = await taken(w); await w.bob.deliver(A, task, "done", [], "claude-code");
  const d = steps(w).at(-1), later = async () => new Issuers([A, B], { get: w.get }).record(steps(w), w.clock.t);
  const ask = await w.ada.proposeConfirm(task, hash(d)); w.clock.t += 5;
  const other = world(t), task2 = await taken(other); await other.bob.deliver(A, task2, "done", [], "claude-code"); other.clock.t += 5; other.bob.revoke(other.bob.s.mandates[0].id); other.clock.t += 400;
  await assert.rejects(other.ada.proposeConfirm(task2, hash(steps(other).at(-1))), /no such delivery/); assert.equal((await other.ada.posted())[0].deliveries[0].withdrawn, true);
  assert.equal((await w.yes(w.ada, ask)).state, "approved"); w.clock.t += 60; w.bob.revoke(w.bob.s.mandates[0].id); assert.equal((await later()).state, "done");
});
test("a confirmed task has its poster's server's receipt, and no later withdrawal by either side undoes it", async (t) => {
  const w = world(t), task = await taken(w); await w.bob.deliver(A, task, "done", [], "claude-code");
  const check = (receipt, chain = steps(w)) => new Issuers([A, B], { get: w.get }).record(chain, w.clock.t, { receipt });
  assert.equal((await w.yes(w.ada, await w.ada.proposeConfirm(task, hash(steps(w).at(-1))))).state, "approved");
  const { receipt } = w.ada.s.posted[0], at = w.clock.t, names = peek(receipt); assert.equal((await check(receipt)).receiptAt, at); assert.equal((await w.ada.posted())[0].receipt, at);
  const gone = (when) => { w.bob.s.mandates[0].revoked = when; w.ada.s.passkeys[0].revoked = when; }; w.clock.t += 600;
  gone(at + 1); assert.equal((await check(receipt)).state, "done"); await assert.rejects(check(), /withdrawn/, "without it, the poster's removed passkey takes the confirmation");
  const by = (key, change = {}, typ = TYP.receipt) => key.sign(typ, { ...names, ...change });
  const bad = { "the taker's server's": by(w.bob.key), "in the taker's server's name": by(w.bob.key, { iss: B }), "another issuer's name": by(w.ada.key, { iss: B }), "another job's": by(w.ada.key, { job: "0".repeat(16) }),
    "another confirmation's": by(w.ada.key, { done: "x" }), "other terms'": by(w.ada.key, { terms: "x" }), "the future's": by(w.ada.key, { iat: w.clock.t + 301 }), "before the confirmation": by(w.ada.key, { iat: at - 1 }), "another document": by(w.ada.key, {}, TYP.revocations) };
  for (const [what, r] of Object.entries(bad)) await assert.rejects(check(r), /withdrawn/, what);
  gone(at); await assert.rejects(check(receipt), /withdrawn/, "that second"); gone(at - 1); await assert.rejects(check(receipt), /withdrawn/, "before it"); gone(undefined);
  for (const [what, r] of Object.entries(bad)) { const c = await check(r); assert.ok(c.state === "done" && c.receiptAt === undefined && c.receiptProblem, what); }
  await assert.rejects(check(receipt, steps(w).toSpliced(2, 1)), /no delivery here/, "it doesn't mend a broken record");
});
test("work withdrawn a moment before it's confirmed gets neither a confirmation nor a receipt", async (t) => {
  const w = world(t), task = await taken(w); await w.bob.deliver(A, task, "done", [], "claude-code");
  const ask = await w.ada.proposeConfirm(task, hash(steps(w).at(-1))); w.bob.revoke(w.bob.s.mandates[0].id); // ada's copy of bob's list is seconds old
  const r = await w.yes(w.ada, ask); assert.equal(r.state, "failed"); assert.match(r.why, /withdrawn/); assert.equal(w.ada.s.posted[0].receipt, undefined); assert.equal(steps(w).length, 3);
});
test("a blocked account's key is refused, whatever it signs", async (t) => {
  const w = world(t), task = await taken(w), was = w.bob.revocations.bind(w.bob), kid = w.bob.passkey().jwk.kid;
  w.bob.revocations = () => { const { jws, ...doc } = was(); doc.keys = [{ kid, revoked_at: null }]; return { ...doc, jws: w.bob.key.sign(TYP.revocations, doc) }; };
  await assert.rejects(w.bob.deliver(A, task, "x", [], "claude-code"), /withdrawn/);
});
test("a server that isn't trusted is refused and never contacted", async (t) => {
  const w = world(t, { [A]: [] }), { result: { task } } = await w.yes(w.ada, w.ada.proposeTask({ title: "x", brief: "y" }));
  const r = await w.yes(w.bob, await w.bob.proposeTake(A, task, "marv", "")); assert.equal(r.state, "failed"); assert.match(r.why, /doesn't trust/);
  assert.ok(!w.fetched.some((u) => u.startsWith(B))); await assert.rejects(w.bob.proposeTake(STRANGER, task, "marv", ""), /trusts/);
});
