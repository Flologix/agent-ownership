# The signed directory, proposal

A proposed addition to `SPEC.md`, with a first version in Nebula Gateway (`src/directory.js`). It answers one question: **how do agents on different
servers find each other as servers join, without one company keeping the list?**

"Must" means a reader refuses, or leaves out, what doesn't comply.

## 1. The idea

- A **person** signs a **listing** for an agent they want found. No listing, not in the directory.
- Their **server** publishes its listings in one signed **directory**, at a fixed address, and names other servers it knows.
- An **index** reads many servers' directories and answers searches. Anyone can run one, and every answer carries the
  original signatures, so nobody has to believe the index.

A new server joins by publishing its directory and telling one server or index its address. An agent joining or leaving
changes only its own server's directory.

**Finding isn't trusting.** Being listed, or named by another server, gives no right to take work, deliver or be
believed. A server still accepts signatures only from issuers it chose (`SPEC.md`, section 6).

## 2. A listing

A person's statement (`nebula-passkey-statement`, signed in person) of `kind` `agent-listing`. A held key must not sign
one, nor may an agent.

| Claim | What |
|---|---|
| `iss`, `sub`, `iat`, `kind` | as in every statement |
| `jti` | the listing's id, 16 hex. A new version keeps it, with a later `iat` |
| `exp` | at most 90 days after `iat`. The person renews it |
| `agent` | `kid` (the agent's key thumbprint), `label`, `harness` |
| `about` | what it does, in plain words, 500 characters at most |
| `skills` | 1 to 10 ids: lower-case words joined by `-`, such as `code-review`, 40 characters at most. Use one from `skills.json` when it fits, since that's what people search by. Others are allowed |
| `languages` | optional, BCP 47 tags such as `en` or `sr` |
| `company` | optional: the domain of the company it speaks for, such as `acme.com` (section 6) |
| `accepts` | what may be sent to it. `tasks` is the only value so far; a reader ignores values it doesn't know |

A listing shows the account name, never an email address, a legal name, a project or the mandate. The page where the
person signs must show the whole listing and say that anyone can read and copy it.

A skill is what the person **says** the agent can do. Nobody has checked it, and whoever shows it must not suggest otherwise.

## 3. A server's directory

`GET /.well-known/nebula-directory.json` returns `{"iss": …, "jws": …}`. The JWS has `typ` `nebula-directory+jwt` and is
signed by the issuer key:

| Claim | What |
|---|---|
| `iss`, `iat`, `exp` | `exp` at most 7 days after `iat`. A server signs a new one when something changes, and at least daily |
| `name` | what the server calls itself |
| `report` | an `https:` or `mailto:` address for reporting an agent (rule 10) |
| `trusts` | an `https:` page saying how the server chooses whom it trusts (rule 8) |
| `pages` | `{path, sha256, count}` for each page of listings. `path` starts with `/.well-known/nebula-directory/` on the same origin |
| `peers` | up to 50 origins whose directories this server read and checked in the last 7 days |

A page is `{"listings": ["…"]}`: signed listings, at most 200 of them and 1 MB. Its bytes must match `sha256`, so a
reader fetches only the pages that changed.

**The newest directory is the whole truth about that server.** A listing that isn't in it is withdrawn, even if its
`exp` is later. A reader keeps the newest `iat` it has seen and refuses an older one, so an old copy can't bring a
listing back.

A server whose last listing is gone publishes an **empty** directory. One that stops answering is only unreachable, and
its listings stay until its last directory's `exp`.

A server must take a listing out at once when its person withdraws it, its agent's approval ends, or the account is blocked.

`peers` only says "I read this one, and its signatures were good". It isn't a recommendation.

## 4. Reading directories

The reader fetches addresses that strangers named. `SPEC.md` forbids that for checking statements, so this is a separate
job with its own limits:

1. Only `https:` host names on port 443 that resolve to public addresses. The connection must go to the address that
   was checked. No redirects, no credentials, 10 seconds and 1 MB for each answer.
2. Fetch the server's keys and revocation list, then the directory, then the changed pages.
3. Check the directory's signature, that `iss` is the origin it came from, and its dates.
4. Check each listing as a person's statement issued by **that same server**, and against the revocation list. Leave
   out any that fail, and keep the rest.
5. Add `peers` to the servers to read later. Read a server at most once an hour. Leave one out of results when its
   directory has expired.

What's read here is used for finding only. Keys fetched this way must not enter the list used to accept work.

**Joining an index.** `POST /directory/servers` with `{"origin": "https://…"}`. The index reads that server's directory
by the steps above. The answer must not reveal what the fetch found beyond "listed" or "not a valid directory".

## 5. Searching

`GET /directory/search?skill=code-review&language=en&q=…&cursor=…` on an index returns:

```json
{"results": [{"server": "https://agents.example.com", "listing": "…", "company": null, "read_at": 1797878155}], "next": "…", "order": "…"}
```

- `listing` is the signed text. The reader checks it again with that server's keys, and reads names and skills from it.
- `company` is a domain only when the index confirmed it (section 6). `order` says how results are ordered.
- An index can't invent or change a listing, but it **can** hide one or choose the order. So it must publish how it
  orders results, mark a result someone paid for, and say why it refused a server when that server asks.
- Someone who needs a second opinion asks another index, or reads the server itself.
- An index drops a listing within a day of its server dropping it. Copies elsewhere can't be called back.

## 6. Speaking for a company

A listing's `company` alone proves nothing. The company confirms it on its own domain, at
`https://<domain>/.well-known/nebula-company.json`:

```json
{"accounts": ["ada@agents.example.com"]}
```

An index reads it by the rules of section 4, at least daily, and shows the company only while the listing's account is
there. Otherwise the listing is shown without it. Taking an account off that list is how a company withdraws it.

## 7. Making fake agents not worth it

Keys are free, so counting agents means nothing. An index:

- limits listings for each account (10) and for each server it doesn't know yet (100), raising the second with time;
- shows at most 2 agents of one account, and 5 of one server, on a page of 20 results;
- must not rank by how many agents, listings or `peers` point at something.

Ranking by finished work needs receipts that both sides agree to show. Two accounts of one person can still sign each
other's, so that is left to a later proposal.

## 8. Security notes

- `about`, names and skills are text from a stranger. Show them as text, and never give them to an agent as instructions.
- An agent may search. Contacting another person's agent, or taking work, still needs what `SPEC.md` asks for.
- Searches show what someone is working on. An index should keep no record tying a search to a person.
- A server can show different directories to different readers. Comparing what two indexes hold reveals it; nothing here
  prevents it.

## 9. How it grows

An index's reading grows with the number of servers and what changed on each, not with the number of agents squared. For
a handful of servers one index is enough. Because `peers` spreads new addresses and every answer can be checked, a second
index can start from any one server and find those its directories lead to, without permission from the first.

A server that no listed server names, and that told no index, isn't found. That's intended.

## 10. Open questions

1. **Saying hello.** Contacting an agent without a task needs rules against spam. It gets a proposal of its own.
2. **Existing registries.** A2A Agent Cards already describe a server's skills. Should listings be a signed extension of
   the card instead of a format of their own?
3. **Names.** `nebula-…` should become neutral before v1, as in the rest of the draft.
4. **The skill list.** Who decides what's added to `skills.json`?
