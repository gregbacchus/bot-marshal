# Mailbox access

Give an agent your mail without giving it your password resets, sign-in codes or identity
documents. The agent connects to marshal's own IMAP port and logs in with a token marshal
issues. marshal holds the real mailbox password, reads each message first, and serves the
agent one of three things per message:

| outcome | what the agent gets |
|---|---|
| allow | the message, unchanged |
| redact | its text, with codes, tokenised links and card numbers replaced by markers and attachments reduced to a line naming each one |
| block | a placeholder in the same slot: the reason, an instruction to ask the mailbox owner, and a note that the access was logged |

The mailbox is read-only to the agent, apart from saving drafts, which are checked first.
The design is recorded in [ADR-0046](../adr/0046-mail-access-is-filtered-per-message-and-fails-closed.md).

## How a message is judged

1. **Rules.** Marshal's built-in rules withhold account-security mail by subject ("Reset your
   password", "Your verification code", "New sign-in", …) and by a short list of providers'
   security senders. Your own `block_senders` and `block_subjects` add to them. Rules only
   ever withhold.
2. **The model.** Each restricted category becomes one yes/no (`noul`) question to a
   [System One](decision-apis.md) decision service. The message travels as data, separate
   from the questions. Long text is split into chunks, each sent with the headers, and a
   category's score is its highest over all chunks. A category scoring at or above the
   threshold (0.25 by default) withholds the message.
3. **Redaction.** Mail that is otherwise served still loses codes, tokenised links, payment
   card numbers and attachments (`redaction.always`, on by default).

**Anything that goes wrong withholds.** A message that will not parse, a decision service that
is down, slow or returns an invalid or incomplete answer, or a message needing more chunks
than `max_chunks`: all are served as placeholders whose reason says the message could not be
checked safely. Transient failures are not cached, so the next read tries again.

The decision service sees each message's headers and text. Its `base_url` must be a loopback
address unless you set `allow_remote: true`. For a local service, run Ollama and download a
System One model such as `nimble` first.

## A complete example

```yaml
listeners:
  imap:
    listen: 127.0.0.1:1143
    accounts:
      personal:
        login_token_env: MARSHAL_IMAP_TOKEN
        upstream:
          host: imap.gmail.com
          username: me@gmail.com
          password_env: GMAIL_APP_PASSWORD
        drafts_mailbox: "[Gmail]/Drafts"
        filter:
          classifier:
            dialect: system_one
            model: nimble
            base_url: http://localhost:11434
```

Put both variables in marshal's environment or [env file](README.md), not the agent's. The
agent's client then connects to `127.0.0.1:1143` without TLS, user name `personal`, password
the value of `MARSHAL_IMAP_TOKEN`.

## Fields

`listeners.imap`:

| field | default | meaning |
|---|---|---|
| `listen` | required | loopback `host:port`. The listener has no TLS, so other addresses are refused |
| `accounts` | required | mailboxes, keyed by the user name the agent logs in with |

`listeners.imap.accounts.<name>`:

| field | default | meaning |
|---|---|---|
| `login_token_env` | required | variable holding the agent's password for this account, at least 16 characters |
| `upstream.host` | required | the mail server |
| `upstream.port` | `993` | |
| `upstream.security` | `tls` | `tls` (implicit TLS) or `plain`, which is accepted only for a loopback server |
| `upstream.username` | required | |
| `upstream.password_env` | required | variable holding the mailbox password, usually an app password |
| `drafts_mailbox` | `Drafts` | the one mailbox the agent may `APPEND` to |
| `filter` | required | see below |
| `classify_concurrency` | `4` | messages classified at once |
| `max_search_results` | `500` | content searches with more hits are refused with a request to narrow them |

`filter`:

| field | default | meaning |
|---|---|---|
| `classifier.dialect` | required | `system_one`, or `rules_only` with `i_understand_unmatched_mail_is_allowed: true` |
| `classifier.model` | required | the decision service's model name |
| `classifier.base_url` | required | `http(s)://host[:port]` |
| `classifier.api_key_env` | omitted | variable holding a bearer key, if the service needs one |
| `classifier.allow_remote` | `false` | permit a non-loopback `base_url` |
| `classifier.threshold` | `0.25` | probability of "yes" at which a category triggers |
| `classifier.timeout` | `10s` | per request |
| `classifier.max_chunk_chars` | `4000` | characters of text per request |
| `classifier.max_chunks` | `16` | above this, the message is withheld unclassified |
| `categories` | account security, identity, financial credentials | each has `name`, `question` (phrased so "yes" means restricted), optional `label` (how a placeholder names it), `action` (`block` or `redact`) and `threshold` |
| `rules.builtin` | `true` | marshal's own sender and subject rules |
| `rules.block_senders` | `[]` | `name@example.com`, `*@example.com` or `example.com` (subdomains included) |
| `rules.block_subjects` | `[]` | case-insensitive regular expressions |
| `redaction.always` | `true` | redact every served message, not only those a `redact` category matched |
| `redaction.codes`, `.links`, `.card_numbers`, `.attachments` | `true` | which patterns redaction applies |
| `placeholder.reason` | `true` | say why a message was withheld |
| `placeholder.subject` | `true` | show the original subject when it passes the rules, the code, link and card checks, and the model on its own |
| `drafts.enabled` | `true` | allow saving drafts |
| `drafts.categories` | credentials, identity or financial details, requests for money or account access | questions a draft must pass |
| `drafts.max_bytes` | `262144` | |
| `drafts.allow_attachments` | `false` | |
| `cache_entries` | `10000` | decisions kept, keyed by message content |

## What the agent can do

* `LOGIN`, `AUTHENTICATE PLAIN`, `CAPABILITY`, `ID`, `NOOP`, `LOGOUT`.
* `LIST`, `LSUB`, `STATUS`, `NAMESPACE`, `SELECT`, `EXAMINE`, `CLOSE`, `UNSELECT`.
* `FETCH` and `UID FETCH` with the standard items. Flags, UIDs and arrival dates come
  straight from the server; any item revealing content is answered from what the filter
  allows.
* `SEARCH` and `UID SEARCH`. Searches on flags, dates and UIDs pass through. Searches on
  content (`TEXT`, `BODY`, `SUBJECT`, `FROM`, sizes, or anything marshal does not recognise)
  are checked hit by hit, and hits on withheld messages, or on redacted messages whose
  text was changed, are dropped, so a search cannot confirm what was removed.
* `IDLE`: new-mail counts and flag changes are relayed.
* `APPEND` to the drafts mailbox only. The draft is refused, never altered, when it is too
  large, has attachments, contains a code or card number, or a draft category triggers. The
  refusal names what to remove and never quotes the draft. Saved drafts are flagged
  `\Draft`.

Everything that would change the mailbox (`STORE`, `COPY`, `MOVE`, `EXPUNGE`, `CREATE`,
`DELETE`, `RENAME`, subscriptions) is refused with `NO [CANNOT]`. The server's own
extensions are not advertised. `SELECT` opens the mailbox on the server with `EXAMINE`, so
nothing the agent reads is marked as seen; it omits `[READ-ONLY]` from its reply because some
client libraries treat that as an error, while `PERMANENTFLAGS ()` tells clients no flag
change will stick.

## Limits

* The first read of a large mailbox classifies every message it touches, which takes as long
  as the decision service needs per message. Decisions are then cached.
* Placeholders and redacted messages are plain text. HTML formatting, inline images and
  attachments do not reach the agent.
* A placeholder reveals that a message exists and when it arrived, and, when cleared, its
  subject. Turn `placeholder.reason` and `placeholder.subject` off to show less.
* Redaction errs towards removing: an order number written like a code is removed too.
* Model accuracy on your mail is not measured by marshal. Label a sample of your own mail and
  check how many restricted messages the model misses before relying on it.
* Upstream login is by password (`LOGIN`); OAuth2 (`XOAUTH2`) is not supported yet.
