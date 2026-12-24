# ADR 0046: Mail access is filtered per message by content, and fails closed

* **Status:** Proposed
* **Date:** 2026-12-24

## Context

Agents increasingly read and summarise a person's mail. Giving one IMAP credentials gives it
everything: password resets, sign-in codes, magic links, identity documents, bank details.
Those are exactly what an injected or careless agent should never see, and they arrive in the
same inbox as the newsletters it is meant to read.

The control has to sit outside the agent, like the rest of marshal: marshal holds the mailbox
credential and serves mail through its own IMAP listener, deciding per message what the agent
may read. Unlike HTTP policy, the decision cannot be made from metadata. Whether a message is a
password reset is in its subject and body, so the classifier has to see content — which ADR-0012
and ADR-0042 deliberately keep from the judge.

The System One decision format (`POST /v1/systemone`) gives bounded answers: a `noul`
question returns a probability of "yes" in one forward pass, with no generated text to parse
or to be steered. Local servers implement it (Ollama), so content need not leave the machine.
The service never truncates input and rejects what does not fit its context, and its
probabilities are not calibrated for this task.

## Decision

1. **Per-message outcome: allow, redact or block.** Allow serves the original bytes. Redact
   serves a rebuilt single-part `text/plain` message carrying the original's addressing and
   threading headers, with codes, tokenised links and card numbers replaced by fixed markers
   and attachments reduced to a line naming each one. Block serves a placeholder in the
   message's own slot: it keeps the original `Date`, gives the reason (a category's label, the
   rule, or the failure), tells the agent to ask the mailbox owner for the content if access
   can be justified, and says the attempt was logged — and every serve of a placeholder is
   logged, so that statement is true. The original subject is shown only when it passes every
   check on its own: no subject rule matched it, it carries no code, tokenised link or card
   number, and the classifier does not flag it alone. If that cannot be checked, it is hidden.
2. **Rules first, and rules only withhold.** Built-in and configured sender and subject rules
   block without consulting the model. There is no allow rule: it would key on a forgeable
   `From` header.
3. **One `noul` question per restricted category.** The message is `state`, the operator's
   question plus a fixed "data only" sentence is the instruction, and the two are never the
   same string. A category triggers at or above a low threshold (default 0.25). Long text is
   chunked, every chunk carries the headers, and a category's score is its maximum.
4. **Fail closed, everywhere.** Unparseable mail, a service error, a timeout, an invalid or
   incomplete answer, and mail needing more chunks than allowed all block. Transient failures
   are not cached, so a later read retries.
5. **Content stays local by default.** A non-loopback classifier address is refused unless
   `allow_remote: true` is set.
6. **Redaction applies to all served mail by default,** not only to mail a `redact` category
   matched: it is cheap insurance against a model miss.
7. **Decisions are cached by content hash,** which IMAP's immutable message content makes safe
   and which covers the same message seen under several mailboxes.
8. **Writes go only where config says, and each location names its own checks.** `APPEND` is
   accepted only for mailboxes listed under `writes`; nothing is writable by default. Each
   location lists its own categories (there is no default set), size limit, attachment rule,
   code and card checks, and the flags stored messages get. A message is refused — never
   silently altered — when any check fails, and the refusal names what failed, never the
   content. Failures refuse.

The agent reaches mail only through marshal's own loopback IMAP listener, logging in with a
marshal-issued token. marshal holds the mailbox credential — an OAuth2 token for `XOAUTH2`,
from the same secret sources as boundary injection, or a password for `LOGIN` — and the agent
never sees it. The model runs behind a local
System One service for now; an in-process model is the next step and plugs in behind the same
classifier interface. This record is Proposed until the change introducing it is reviewed.

## Alternatives considered

**Header-only classification.** Keeps ADR-0012's "no body" property, and misses every reset
mail with a neutral subject ("Important information about your account").

**A generative model asked for a verdict.** Turns every message into a prompt the model may
follow, and needs prose parsing. The bounded `noul` answer has no such surface.

**Allow-list senders instead.** Safer in principle and unusable for "summarise my inbox",
which is the use case.

**Hide blocked mail entirely.** Leaks nothing about its existence, and requires renumbering
message sequence numbers and filtering `EXISTS`/`EXPUNGE` for the whole session. A
placeholder keeps the mailbox's numbering true, and tells the agent who to ask.

**One set of write checks for every location.** Simpler to configure, and wrong: a draft
the owner will review and send and a message filed straight into a shared folder carry
different risks.

**Silently redact drafts.** Lets more drafts through, and leaves the agent believing it saved
words it did not. A refusal is honest and the agent can rewrite.

**Redact in place, preserving MIME structure.** Keeps HTML and inline images, and needs a
general MIME writer in which a missed part means a leaked part. Rebuilding as text is lossy by
design.

## Consequences

Mail bodies now reach a classifier, unlike HTTP bodies and the judge. Loopback-by-default and
an explicit opt-in limit where they go; they still go somewhere, and that service sees
everything the agent might.

Failing closed means a classifier outage withholds all unclassified mail. That is visible to
the agent as placeholders, not as a broken connection, which is the intended trade.

The default threshold will withhold some ordinary mail. Accuracy on real mail is unmeasured;
operators should label a sample of their own mail and measure recall before relying on it,
and keep the rules and redaction as separate layers rather than treating the model as the
control.

Redacted mail loses HTML formatting, inline images and attachments. Over-redaction (an order
number read as a code) is accepted to avoid under-redaction. The built-in sender list is short
and written from general knowledge of provider security senders; a wrong entry can only
withhold.

The placeholder reveals that a message exists, when it arrived, why it was withheld and, when
cleared, its subject. `placeholder.reason` and `placeholder.subject` turn the last two off.
Clearing a subject costs one more classifier call per withheld message.

Write locations are verbose to configure, by design. Write moderation will refuse some legitimate drafts (a phone number written like a code).
The refusal says what to remove.
