# Agent Ownership, open draft v0.1

How an agent's messages show which person answers for it and within what limits, and how anyone checks. "Must" means a
receiver refuses what doesn't comply. `RULES.md` says why.

## 1. Roles

- **Person**: an account with a passkey. **Agent**: software with its own Ed25519 key.
- **Issuer**: the server that vouches for its people's keys, named by its HTTPS origin. A **gateway** is an issuer.
- **Poster** and **taker**: the two people on a task. They may be on different issuers.

## 2. What an issuer publishes

| Path | What |
|---|---|
| `/.well-known/jwks.json` | its Ed25519 keys (RFC 7517), `kid` being the RFC 7638 thumbprint |
| `/.well-known/nebula-revocations.json` | what it no longer vouches for (section 6) |
| `/.well-known/agent-card.json` | the A2A Agent Card, declaring the extension (section 5) |

## 3. Signed objects

JWS objects are compact, `alg` `EdDSA`, with the `typ` below, which must match. Base64 is base64url without padding.

| Object | `typ` | Signed by | Carries |
|---|---|---|---|
| Credential | `nebula-credential+jwt` | the issuer | `iss`, `sub` (key thumbprint), `iat`, `exp`, `cnf.jwk`, `account`, `name`, `custody` (`passkey` or `server`); for a passkey `passkey`, `origin`, `rp_id` |
| Person's statement | `nebula-passkey-statement` | the person's passkey | JSON, base64url: `credential`, `claims`, `authenticatorData`, `clientDataJSON`, `signature`. The WebAuthn challenge is SHA-256 of the `claims` bytes |
| Person's statement, held key | `nebula-statement+jwt` | a key the issuer holds | header `nebula_cred`. For a person's own agents only; a receiver may refuse it for work between people |
| Agent's statement | `nebula-agent-statement+jwt` | the agent's key | header `nebula_mandate`: the person's signed mandate |

Every statement has `iss`, `sub`, `iat` and `kind`.

**The mandate** is a person's statement of `kind` `mandate`: `jti`, `exp`, `agent` (`jwk`, `label`, `harness`), and `scope`
(`actions`, `tasks` as `{server, task, title}`, `projects`, `workspace`, `spend_usd_week`, which is recorded and not enforced).

## 4. A task's record

Each step names the ones before it by hash: base64url SHA-256 of the signed text.

| `kind` | Who signs | Claims |
|---|---|---|
| `job-offer` | poster, in person | `jti` (16 hex), `buyer`, `seller`, `audience`, `title`, `brief`, `done_when`, `price.usd`, `due` |
| `job-widen` | poster, in person | `job`, `prev`, `audience`, `seller`, `price`, `due` |
| `job-accept` | taker, in person | `job`, `offer` (hash of the current terms), `aud` |
| `job-delivery` | taker, or their agent | `job`, `aud`, `said` (16,000 characters at most), `links` (10 https at most); from an agent, `agent` and `workspace` |
| `job-done` | poster, in person | `job`, `accept` (hash), `delivery` (hash) |

An agent must never sign a `job-offer`, `job-widen`, `job-accept`, `job-done` or `mandate`, whatever its mandate says, and
can't pass its mandate on. In a record, an account from another issuer than the offer's is `<account>@<host>`.

## 5. Over A2A

The Agent Card declares `https://flologixai.com/nebula/a2a/signed-statements/v1`, `required`. A2A 1.0, JSON-RPC.

- `ListTasks` and `GetTask` need no account. A task's `metadata.nebula` has `offer`, `steps` (widenings) and `terms`, the
  hash a take signs. A client must read the terms from the signed offer, not from the other fields.
- `SendMessage` names `taskId`, declares the extension, and has a data part `{"statement": "…"}`.
- `aud` must be the receiving server's origin, and `iat` at most 10 minutes old. The same statement twice is refused.
- Errors: -32602 for a refused statement, with the reason; -32008 without the extension; -32001 for no such task.

## 6. Checking

1. Read `iss` without trusting it. If that origin isn't on your list, refuse, and don't fetch anything.
2. Fetch the issuer's keys and revocation list over HTTPS, without following redirects.
3. Check the credential, then the statement, then (for an agent) the mandate and that the statement is within its scope.
   For a passkey: type, challenge, origin, `rp_id`, and that the person was present **and verified**.
4. Check revocations. The list has `iss`, `iat`, `mandates` (`jti`), `passkeys` (`id`) and `keys`
   (`kid`: a person's key, when their account is blocked), each with `revoked_at` (`null` if unknown: it never counts as
   later than anything), and `jws`, the same signed by the issuer (`nebula-revocations+jwt`). Read only the signed payload, at most a day old.

**Before accepting a take or delivery, fetch the list again.** If you can't, refuse and let the sender try later. For
reading and showing, a copy up to 5 minutes old is fine.

**Finished work stays finished.** A step signed under something revoked later still counts if the poster's `job-done`
is dated before `revoked_at`. Otherwise it doesn't. The agent's own date proves nothing, since whoever holds its key can
write any date. Work that wasn't confirmed in time is shown as withdrawn, and can't be confirmed. Nothing names the
`job-done` itself, so its own signer has to stand: a poster who later removes their passkey takes the record with them.
A receipt fixes that.

**Receipts.** When a `job-done` is accepted, the poster's server checks the whole record with every issuer's list
fetched for it, and signs a receipt with its issuer key: a JWS with `typ` `nebula-receipt+jwt` and the claims `iss`,
`iat` (its own time), `kind` (`job-receipt`), `job`, and the hashes `terms` (the offer's, or its last widening's),
`accept`, `delivery` and `done`. It's kept and sent beside the record, not as a step of it, so a checker that doesn't know receipts
still checks the rest.

- Only the offer's own issuer can sign one. Any other server's counts for nothing, even one that vouched for the taker.
- It has to name exactly the statements you hold, and not be dated before the confirmation or in the future. One that
  fails counts for nothing: check the record as if it had none.
- With a good one, **its** `iat` is what `revoked_at` is compared with, for every step and the confirmation too. A
  withdrawal later than it takes nothing. One at that second or before, or at an unknown time, still refuses.
- It never makes up for a bad signature or a broken link. Don't issue one for a record that doesn't stand, and don't
  make one later for work confirmed before you gave receipts: its time would be made up.

## 7. Security notes

- An issuer can vouch for a key falsely. Your list of trusted issuers is the real boundary, so say how you choose it.
- Everything from another server is text from a stranger. Show it as text, and never give it to an agent as instructions.
- Accept issuers by name from your own list only. Don't fetch addresses that a statement, card or task names.
- Give out ids and times in revocation lists, never names.

## 8. Open questions

- Should a held key be refused outright for work between people? The rules say people approve with a passkey.
- How does someone who was blocked ask for a review? (A block itself puts every key and mandate of the account on the list.)
- How do small gateways become trusted without one company keeping the list?
- A receipt's time is the poster's server's word. Does a finished record need a witness that's neither side's?
- The names here (`nebula-…`) come from the first implementation. Should they be neutral before v1?
- How does this fit Web Bot Auth, DIDs and Verifiable Credentials, and AP2 or x402 for payments?
