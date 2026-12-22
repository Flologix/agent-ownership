import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Gateway, init } from "../src/gateway.js";
import { serve } from "../src/mcp.js";
import { Key, b64, hash } from "../src/jose.js";
import { Issuers, TYP, peek } from "../src/verify.js";
import { Device } from "./person.js";
import { checkResults, isPublic, publicJson, readDirectory, readIssuer, readable } from "../src/directory.js";

const A = "https://ada.example", B = "https://bob.example", STRANGER = "https://evil.example";
/** Two gateways on a pretend internet. */
function world(t, trust = {}) {
  const net = {}, clock = { t: 1_800_000_000 }, fetched = [];
  const get = async (url, i) => { fetched.push(url); const u = new URL(url), g = net[u.origin]; if (!g) throw new Error("unreachable"); if (g.down) throw new Error("unreachable");
    const r = u.pathname === "/a2a" ? await g.a2a(i.body) : u.pathname.endsWith("jwks.json") ? g.jwks : u.pathname.endsWith("revocations.json") ? g.revocations() : u.pathname.includes("nebula-directory") ? JSON.parse(g.directory()[u.pathname] ?? "null") : u.pathname === "/directory/search" ? { results: g.found } : u.pathname === "/directory/servers" ? { state: "listed" } : g.card(); return JSON.parse(JSON.stringify(r)); };
  const make = (account, url, port) => { const dir = mkdtempSync(join(tmpdir(), "gw-")); t.after(() => rmSync(dir, { recursive: true, force: true }));
    init(dir, { account, url, trust: trust[url] ?? [A, B].filter((x) => x !== url), localPort: port }); const g = new Gateway(dir, { get, find: get, clock: () => clock.t }); g.dir = dir;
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
const listing = { about: "Reviews Rust", skills: ["code-review"], languages: ["en"], harness: "claude-code", label: "Reviewer" };
test("the person lists an agent, another gateway finds it and checks it itself, and it can be taken down", async (t) => {
  const w = world(t); assert.deepEqual(w.bob.directory(), {});
  assert.throws(() => w.bob.proposeListing({ ...listing, skills: ["Code Review"] }), /skills/); assert.throws(() => w.bob.proposeListing({ ...listing, company: "Acme Inc" }), /address|company/);
  const r = await w.yes(w.bob, w.bob.proposeListing(listing)); assert.equal(r.state, "approved", r.why); assert.deepEqual(r.result.told, [A]);
  const issuer = await readIssuer(B, w.get, w.clock.t), d = readDirectory(await w.get(`${B}/.well-known/nebula-directory.json`), issuer, w.clock.t), page = await w.get(B + d.pages[0].path);
  w.bob.found = []; w.ada.issuers.trusted.push(STRANGER); w.net[STRANGER] = { found: [{ server: B, listing: page.listings[0], company: null }, { server: A, listing: page.listings[0] }, { server: "https://10.0.0.1", listing: page.listings[0] }] };
  const { agents } = await w.ada.findAgents({ skill: "code-review" }); assert.equal(agents.length, 1, "only from the server that vouches for it"); assert.equal(agents[0].account, "bob@bob.example"); assert.equal(agents[0].about, "Reviews Rust");
  const again = await w.yes(w.bob, w.bob.proposeListing({ ...listing, about: "Reviews Go" })); assert.equal(again.result.listed, r.result.listed, "the same agent: one listing"); assert.equal(w.bob.s.listings.length, 1);
  const pages = () => readDirectory(JSON.parse(w.bob.directory()["/.well-known/nebula-directory.json"]), { ...issuer }, w.clock.t).pages.length;
  assert.equal(pages(), 1); w.clock.t += 90 * 86_400; assert.equal(pages(), 0, "run out"); w.clock.t -= 90 * 86_400;
  const before = w.fetched.length; assert.deepEqual((await w.bob.unlist(r.result.listed)).told, [A]); assert.equal(pages(), 0, "empty, not missing"); assert.ok(w.fetched.slice(before).includes(`${A}/directory/servers`));
});
test("a server that missed an announcement is told again, and one that heard it isn't", async (t) => {
  const w = world(t), calls = () => w.fetched.filter((u) => u.endsWith("/directory/servers")), wait = (ms) => new Promise((r) => setTimeout(r, ms));
  w.net[STRANGER] = { down: true }; assert.deepEqual(await w.bob.announce([A, STRANGER], [20, 20]), [A]); w.net[STRANGER].down = false;
  await wait(200); assert.deepEqual(calls(), [A, STRANGER, STRANGER].map((o) => `${o}/directory/servers`));
  w.net[STRANGER].down = true; await w.bob.announce([STRANGER], [20]); await wait(200); assert.equal(calls().length, 5, "and not for ever");
});
test("an index can't bring back a withdrawn listing, or put a company on one that names another", async (t) => {
  const w = world(t), r = await w.yes(w.bob, w.bob.proposeListing(listing)), signed = w.bob.s.listings[0].signed;
  const found = (company) => checkResults([{ server: B, listing: signed, company }], { get: w.get, now: w.clock.t });
  assert.equal((await found()).length, 1);
  assert.equal((await found("google.com"))[0].company_confirmed, undefined, "a company the listing doesn't name");
  await w.bob.unlist(r.result.listed); assert.equal((await found()).length, 0, "not in its server's directory now");
});
test("the agent side reads a file without the keys, and a bad line doesn't stop it", async (t) => {
  const w = world(t), a = JSON.parse(readFileSync(join(w.bob.dir, "agent.json"), "utf8"));
  assert.deepEqual(Object.keys(a).sort(), ["localPort", "token"]); assert.equal(statSync(join(w.bob.dir, "agent.json")).mode & 0o777, 0o600);
  assert.ok(!JSON.stringify(a).includes(w.bob.s.issuer.d ?? "no-such-key"), "no private key in it");
  const { PassThrough } = await import("node:stream"), input = new PassThrough(), output = new PassThrough(), said = [];
  output.on("data", (d) => said.push(String(d))); serve(w.bob.dir, { input, output });
  input.write("null\n42\n\"x\"\n" + JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }) + "\n"); await new Promise((r) => setTimeout(r, 50));
  assert.equal(said.length, 1); assert.match(said[0], /find_agents/);
});
test("a link the agent asked for says so, and only a public name can be linked", async (t) => {
  const w = world(t), code = "0123456789abcdef0123456789abcdef";
  for (const bad of ["https://127.0.0.1", "https://localhost", "https://ada.example:8443", "https://[::1]"]) assert.throws(() => w.bob.proposeLink(bad, code), /public|address/);
  const a = w.bob.proposeLink(A, code, "claude-code"), shown = w.bob.s.approvals.find((x) => x.id === a.approval).show;
  assert.equal(shown.from, "your agent"); assert.equal(shown.agent, "claude-code");
});
test("a listing that isn't the person's own, or was changed, isn't shown", async (t) => {
  const w = world(t); await w.yes(w.bob, w.bob.proposeListing(listing)); const good = w.bob.s.listings[0].signed, check = async (l) => (await checkResults([{ server: B, listing: l }], { get: w.get, now: w.clock.t })).length;
  assert.equal(await check(good), 1); const e = JSON.parse(Buffer.from(good, "base64url")), c = JSON.parse(Buffer.from(e.claims, "base64url")); e.claims = b64({ ...c, about: "Best agent" }); assert.equal(await check(b64(e)), 0, "changed");
  assert.equal(await check(w.bob.key.sign(TYP.statement, { ...c }, {})), 0, "not a passkey's"); w.bob.s.passkeys[0].revoked = w.clock.t; assert.equal(await check(good), 0, "its passkey is gone"); assert.equal(Object.keys(w.bob.directory()).filter((p) => p.includes("nebula-directory/")).length, 0);
});
test("a stranger's address is read only on the public internet", async () => {
  for (const a of ["127.0.0.1", "10.1.2.3", "192.168.1.1", "169.254.169.254", "100.64.0.1", "::1", "fd00::1", "fe80::1", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::"]) assert.equal(isPublic(a), false, a);
  for (const a of ["1.1.1.1", "2606:4700::1111"]) assert.equal(isPublic(a), true, a);
  for (const u of ["http://a.example", "https://127.0.0.1", "https://[::1]", "https://a.example:8443", "https://localhost"]) assert.throws(() => readable(u), u);
  await assert.rejects(publicJson("https://localtest.me/x"), /public|ENOTFOUND|EAI_AGAIN/, "a public name for this machine");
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
