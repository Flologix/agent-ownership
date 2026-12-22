// The signed directory (DIRECTORY.md): a person's signed listing of an agent, a server's signed list of them, and
// checking what a search returned. Finding isn't trusting: nothing here adds a server to the ones you take work from.
import { lookup } from "node:dns";
import { request } from "node:https";
import { BlockList, isIP } from "node:net";
import { checkJws, hash, json, readJws } from "./jose.js";
import { MAX_DOC, SKEW, TYP, checkSignatures, need, nowSecs, originOf, readRevocations, revokedAt } from "./verify.js";

const DAY = 86_400, LISTING_DAYS = 90, PATH = "/.well-known/nebula-directory";
const inside = new BlockList();
for (const [a, n] of [["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 3]]) inside.addSubnet(a, n, "ipv4");
const outside6 = new BlockList(); outside6.addSubnet("2000::", 3, "ipv6");
for (const [a, n] of [["2001::", 23], ["2001:db8::", 32], ["2002::", 16], ["3fff::", 20]]) inside.addSubnet(a, n, "ipv6");
/** Whether an address is on the public internet: not this machine, not its network. */
export const isPublic = (a) => (isIP(a) === 4 ? !inside.check(a, "ipv4") : isIP(a) === 6 && outside6.check(a, "ipv6") && !inside.check(a, "ipv6"));
/** A server's origin that may be read though nobody chose it: a public https name on the usual port. */
export function readable(raw) {
  const o = originOf(raw), u = o && new URL(o); need(u?.protocol === "https:" && !u.port && u.hostname.includes(".") && !isIP(u.hostname.replace(/[[\]]/g, "")), "not a public https address");
  return o;
}
/** Reads JSON at a stranger's address. The connection goes only to an address that was checked; redirects aren't followed. */
export function publicJson(url) {
  readable(new URL(url).origin);
  const guarded = (host, opts, cb) => lookup(host, { all: true }, (e, all) => { const bad = e ?? (all.length && all.every((a) => isPublic(a.address)) ? null : new Error("not a public address")); bad ? cb(bad) : opts.all ? cb(null, all) : cb(null, all[0].address, all[0].family); });
  return new Promise((res, rej) => {
    const q = request(url, { lookup: guarded, agent: false, signal: AbortSignal.timeout(10_000) }, (r) => {
      if (r.statusCode !== 200) { r.resume(); return rej(new Error(`HTTP ${r.statusCode}`)); }
      const parts = []; let n = 0; r.on("error", rej); r.on("data", (p) => { n += p.length; if (n > MAX_DOC) q.destroy(new Error("too long an answer")); else parts.push(p); }); r.on("end", () => { try { res(json(Buffer.concat(parts), "answer")); } catch (e) { rej(e); } });
    });
    q.on("error", rej); q.end();
  });
}

const words = (v, max) => typeof v === "string" && v.trim() && [...v].length <= max, few = (l, min, max, ok) => Array.isArray(l) && l.length >= min && l.length <= max && l.every((x) => typeof x === "string" && ok.test(x));
/** A listing's claims, within their limits (DIRECTORY.md, 2). */
export function listingShape(c) {
  need(c.kind === "agent-listing" && /^[0-9a-f]{16}$/.test(c.jti ?? ""), "that isn't a listing");
  need(words(c.about, 500), "about: 1 to 500 characters");
  need(few(c.skills, 1, 10, /^(?=.{2,40}$)[a-z0-9]+(-[a-z0-9]+)*$/), "skills: 1 to 10, small letters, digits and - only, such as code-review");
  need(c.languages === undefined || few(c.languages, 0, 10, /^(?=.{2,12}$)[A-Za-z0-9]+(-[A-Za-z0-9]+)*$/), "languages: short codes, such as en");
  need(words(c.agent?.label, 60) && words(c.agent?.harness, 40) && words(c.agent?.kid, 100), "the listing names no agent");
  if (c.company !== undefined) need(typeof c.company === "string" && readable(`https://${c.company}`) === `https://${c.company}`, "company: its domain, such as acme.com");
  need(Number.isInteger(c.exp) && c.exp <= c.iat + LISTING_DAYS * DAY, "it lasts 90 days at most");
  return c;
}
/** A signed listing from `issuer` (`origin`, `jwks`, `revoked`): who answers for the agent, and what they say of it. */
export function checkListing(signed, issuer, now = nowSecs()) {
  const c = checkSignatures(signed, issuer.jwks, now); need(c.custody === "passkey" && !c.agent && originOf(c.issuer) === issuer.origin, "not signed by a person of that server");
  // The same account names a task's signer may have (Issuers.party): nothing else reaches the agent.
  need(/^[A-Za-z0-9_-]{1,64}$/.test(c.account ?? ""), "not an account name");
  need(revokedAt(c, issuer.revoked) === undefined, "withdrawn"); listingShape(c.claims); need(c.claims.exp > now, "it has run out");
  return { account: `${c.account}@${new URL(issuer.origin).host}`, name: c.name, ...c.claims };
}
/** What a stranger's server publishes about its keys, for checking a listing only. Never put it in your trusted issuers. */
export async function readIssuer(origin, get = publicJson, now = nowSecs()) {
  const [jwks, list] = await Promise.all([get(`${readable(origin)}/.well-known/jwks.json`), get(`${origin}/.well-known/nebula-revocations.json`)]); need(Array.isArray(jwks?.keys), "no keys there");
  return { origin, jwks, revoked: readRevocations(list, jwks, origin, now) };
}
/** The listings in `origin`'s directory now (DIRECTORY.md 3: one that isn't in it is withdrawn), from that server itself. */
export async function listedNow(origin, issuer, get = publicJson, now = nowSecs()) {
  const c = readDirectory(await get(`${origin}/.well-known/nebula-directory.json`), issuer, now), all = new Set();
  for (const p of (Array.isArray(c.pages) ? c.pages : []).slice(0, 10)) {
    need(typeof p?.path === "string" && p.path.startsWith("/.well-known/nebula-directory/"), "a page isn't where pages are");
    for (const l of (await get(origin + p.path))?.listings ?? []) all.add(l);
  }
  return all;
}
/**
 * Search results, each checked with its own server's keys and found in that server's directory now; one that fails is
 * left out. An index can't bring back a listing its server withdrew, or put a company on one that names another.
 */
export async function checkResults(results, { get = publicJson, own, now = nowSecs() } = {}) {
  const issuers = new Map(), of = (o) => issuers.get(o) ?? issuers.set(o, own?.origin === o ? Promise.resolve(own) : readIssuer(o, get, now)).get(o);
  const lists = new Map(), listed = (o, issuer) => lists.get(o) ?? lists.set(o, own?.origin === o && own.listed ? Promise.resolve(own.listed()) : listedNow(o, issuer, get, now)).get(o);
  const all = await Promise.allSettled((Array.isArray(results) ? results : []).slice(0, 20).map(async (r) => {
    const server = originOf(r.server), issuer = await of(server), l = checkListing(r.listing, issuer, now);
    need((await listed(server, issuer)).has(r.listing), "withdrawn: not in its server's directory");
    return { ...l, server, company: undefined, company_confirmed: typeof r.company === "string" && r.company === l.company ? r.company : undefined };
  }));;
  return all.filter((r) => r.status === "fulfilled").map((r) => r.value);
}
/** This server's directory: signed listings in, the documents to serve out, by path. */
export function directory(key, origin, listings, { name, report, trusts, peers = [], now = nowSecs() }) {
  const pages = {}, list = [];
  for (let i = 0; i < listings.length; i += 200) { const text = JSON.stringify({ listings: listings.slice(i, i + 200) }), sha256 = hash(text), path = `${PATH}/${sha256}.json`; pages[path] = text; list.push({ path, sha256, count: Math.min(200, listings.length - i) }); }
  const jws = key.sign(TYP.directory, { iss: origin, iat: now, exp: now + 7 * DAY, name, report, trusts, pages: list, peers });
  return { [`${PATH}.json`]: JSON.stringify({ iss: origin, jws }), ...pages };
}
/** A server's signed directory, checked: its claims. */
export function readDirectory(doc, issuer, now = nowSecs()) {
  const read = readJws(doc?.jws ?? "", TYP.directory), k = issuer.jwks.keys.find((x) => x.kid === read.header.kid), c = read.claims; need(k, "the directory isn't signed by its server"); checkJws(read, k);
  need(c.iss === issuer.origin, "the directory is another server's"); need(c.iat <= now + SKEW && c.exp > now && c.exp <= c.iat + 7 * DAY, "the directory is out of date");
  return c;
}
