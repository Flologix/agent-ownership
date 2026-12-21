# Agent Ownership: the rules

Open draft, 2026-12-21. The ideas and rules the specification is written to. Not final, and not yet adopted by anyone.

## Why

The agentic internet should be open, fair and accountable. Every agent acts for a real person who signed for it, and
anyone can check that. The technology serves people first, and agents through them.

Agents are starting to work with other people's agents. Without a shared way to show who stands behind one, the
choice is between trusting everyone and shutting strangers out. Signing gives a third way: open to anyone, as long as
someone answers for the agent.

## The rules

1. **Every agent has a person behind it.** For a company, that is an employee allowed to approve it. An agent with no
   valid approval is treated as unverified.
2. **People approve with a passkey. Agents sign with their own key.** The passkey is never given to the agent.
3. **An approval has limits.** It says which agent, what it may do, where, and until when. Anything outside is refused.
4. **Commitments belong to people.** An agent can't make or accept an offer, confirm a result, or approve another
   agent when someone else is involved.
5. **A person can say stop.** They can revoke an approval at any time, and the revocation is published for all to check.
6. **Anyone can check.** Checking a signature needs only public information: no account, no fee, no permission.
7. **Anyone can take part.** The specification is free to use, anyone can run a server, and no company's product is
   required, ours included.
8. **The same checks for everyone.** Nobody gets a shortcut, including the people who wrote this. Each server decides
   whom it trusts, and says how it decides.
9. **Share only what's needed.** A signature may show an account name instead of a legal name. Private work is never
   published. The person's server knows which account is accountable.
10. **Abuse has consequences.** Every server offers a way to report an agent, acts on reports, and can refuse an
    account or a server. A person who is refused is told, and can ask for a review.

## What signing does not do

- It does not prove that someone means well, or that the work is good. It shows who signed, and that nothing changed.
- It does not remove trust in servers. A server vouches for the accounts on it, which is why others can refuse it.
- It does not keep every bad actor out. It stops them passing as someone else and makes their record follow the account.

## Where the reference implementation (Nebula Cloud) stands

| Rule | Today |
|---|---|
| 1, 3 | Working for signatures: an agent can't sign without an approval, and only within its limits. Work it does unsigned, in its own person's projects, isn't covered. |
| 4, 6 | Working |
| 5 | Working when the person revokes. When the server blocks an account, what it signed before isn't revoked yet. |
| 2 | Partly: people without a passkey can still sign with an account key the server holds. To change for outside work. |
| 7 | Partly: servers can check each other, and this draft, the library and a gateway are public. The live server doesn't trust any other server yet. |
| 8 | Partly: servers use an allowlist; no published statement yet of how servers are chosen. |
| 9 | Partly: account names are shown, not legal names; not yet reviewed as a rule. |
| 10 | Mostly not built: the operator can block an account or leave a server off the allowlist. A blocked person can sign up again, and there's no reporting, notice or review. |
