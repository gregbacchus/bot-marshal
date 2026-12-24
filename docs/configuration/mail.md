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

The mailbox is read-only to the agent, except for the mailboxes you list under `writes`, each
with the checks a message must pass before it is stored there.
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

Or run the model inside marshal, with no service at all: define it under
[`decision.models`](decision-models.md) and name it with `dialect: embedded`. The same questions
and the same checks on the answer apply, so it fails closed the same way.

```yaml
classifier:
  dialect: embedded
  model: laya            # a name under decision.models
  threshold: 0.25
  max_chunk_chars: 6000
  max_chunks: 16
```

## A complete example

```yaml
state_dir: ~/.local/state/bot-marshal   # keeps the OAuth2 refresh token across restarts
listeners:
  imap:
    listen: 127.0.0.1:1143
    accounts:
      personal:
        login_token_env: MARSHAL_IMAP_TOKEN
        upstream:
          host: imap.gmail.com
          username: me@gmail.com
          auth:
            mechanism: xoauth2
            source:
              type: oauth2
              grant: authorization_code
              authorization_endpoint: https://accounts.google.com/o/oauth2/v2/auth
              token_endpoint: https://oauth2.googleapis.com/token
              redirect_uri: http://127.0.0.1:7777
              client_id: YOUR_CLIENT_ID.apps.googleusercontent.com
              client_auth: client_secret_post
              client_secret: { type: env, var: GMAIL_OAUTH_CLIENT_SECRET }
              scope: ["https://mail.google.com/"]
        writes:
          - mailbox: "[Gmail]/Drafts"
            flags: ['\Draft', '\Seen']
            checks:
              categories:
                - name: secrets
                  label: passwords, codes or keys
                  question: "Does this message contain a password, a sign-in, verification or recovery code, an API key, or another credential?"
                - name: identity_or_financial
                  label: identity or financial details
                  question: "Does this message contain identity numbers, such as a passport, driver licence or tax number, or full bank account or payment card details?"
                - name: risky_request
                  label: a request for money or account access
                  question: "Does this message ask the recipient to send money, change payment or bank details, share a password or code, or grant access to an account?"
        filter:
          classifier:
            dialect: system_one
            model: nimble
            base_url: http://localhost:11434
```

Put both variables in marshal's environment or [env file](README.md), not the agent's. Then
enrol the mailbox once, in a browser, and start marshal:

```bash
marshal secrets oauth login imap-personal --open
marshal serve
```

The agent's client connects to `127.0.0.1:1143` without TLS, user name `personal`, password
the value of `MARSHAL_IMAP_TOKEN`.

## Logging in to the mail server

`upstream.auth` names a SASL mechanism and a secret source for it. The source takes exactly
the shape of a `request_transforms.secrets[].source` — see [OAuth2 credentials](oauth2.md)
and [Transforms](transforms.md#secret-injection) — and is resolved on every login to the
server, so an OAuth2 access token is minted when needed and refreshed when it expires.

| `mechanism` | the source supplies | for |
|---|---|---|
| `xoauth2` | an OAuth2 access token, sent with `AUTHENTICATE XOAUTH2` | Gmail and Google Workspace, Outlook.com and Microsoft 365, others offering `AUTH=XOAUTH2` |
| `login` | a password, sent with `LOGIN` | an app password, a local bridge, a server without OAuth2 |

An OAuth2 source here goes by the name `imap-<account>`: that is its key in the token store
and the name `marshal secrets oauth login`, `status`, `refresh` and `logout` take. The
interactive grants (`authorization_code`, `device_code`) need [`state_dir`](README.md#state_dir)
so the refresh token survives a restart.

marshal checks the server's capabilities first and refuses to send a token to a server that
does not offer `AUTH=XOAUTH2`. It sends the token in the same command when the server offers
`SASL-IR`, and after a continuation otherwise. A rejected token fails the agent's login with
`NO [UNAVAILABLE]`; the server's reason is not passed on.

### What you set up yourself

You register an OAuth client with the provider; marshal cannot do that for you. Then you run
`marshal secrets oauth login imap-<account>` once and approve access in a browser.

Desktop mail apps don't ask you to register a client because their makers registered one and
built its ID into the app; Thunderbird's [source](https://searchfox.org/comm-central/source/mailnews/base/src/OAuth2Providers.sys.mjs)
says so, and asks others not to reuse its values. OAuth's Dynamic Client Registration
([RFC 7591](https://www.rfc-editor.org/rfc/rfc7591)) would let marshal register itself, but
Google does not offer it — its [discovery document](https://accounts.google.com/.well-known/openid-configuration)
has no registration endpoint — and marshal does not implement it. Registering your own client
is a one-time step; reusing another app's client ID would mean signing in as that app.

**Gmail and Google Workspace.** IMAP is `imap.gmail.com`, port 993, and the scope for IMAP
is `https://mail.google.com/`. In Google Cloud console, create an OAuth client of type
*Desktop app*, and use the client ID and secret it gives you with the example above. Google
documents loopback redirects on any port for desktop clients and says refresh tokens are
always returned to them. While the app's publishing status is *Testing*, Google expires its authorizations,
refresh token included, seven days after consent; publish it, or expect to log in again
weekly. Workspace accounts no longer accept password sign-in from third-party apps, so
`xoauth2` is the only choice there.

**Outlook.com and Microsoft 365.** IMAP is `outlook.office365.com`, port 993, and Outlook.com
requires OAuth2. Register an application in Microsoft Entra, add the delegated permission
`IMAP.AccessAsUser.All`, and use the device-code grant, which needs no browser on the host:

```yaml
          auth:
            mechanism: xoauth2
            source:
              type: oauth2
              grant: device_code
              device_authorization_endpoint: https://login.microsoftonline.com/common/oauth2/v2.0/devicecode
              token_endpoint: https://login.microsoftonline.com/common/oauth2/v2.0/token
              client_id: YOUR_APPLICATION_ID
              client_auth: none
              scope: ["https://outlook.office.com/IMAP.AccessAsUser.All", "offline_access"]
```

Use `consumers` in place of `common` for personal accounts only, `organizations` for work
accounts only, or your tenant ID. Microsoft makes the device-code flow available only to public
client applications, so set the registration to be treated as a public client.

These provider details come from [Google's XOAUTH2 protocol](https://developers.google.com/workspace/gmail/imap/xoauth2-protocol),
[Google's desktop-app OAuth guide](https://developers.google.com/accounts/docs/OAuth2InstalledApp),
[Google's testing-status rules](https://support.google.com/cloud/answer/15549945),
[Microsoft's IMAP OAuth guide](https://learn.microsoft.com/en-us/exchange/client-developer/legacy-protocols/how-to-authenticate-an-imap-pop-smtp-application-by-using-oauth)
and [device-code flow](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-device-code)
([public clients only](https://learn.microsoft.com/entra/msal/dotnet/acquiring-tokens/desktop-mobile/device-code-flow)),
and the providers' IMAP settings pages for [Gmail](https://knowledge.workspace.google.com/admin/sync/set-up-gmail-with-a-third-party-email-client)
and [Outlook.com](https://support.microsoft.com/office/pop-imap-and-smtp-settings-8361e398-8af4-4e97-b147-6c6c4ac95353).
marshal's own tests use a scripted server and token endpoint, not a real provider.

A password works the same way, from any source:

```yaml
          auth:
            mechanism: login
            source: { type: env, var: MAIL_APP_PASSWORD }
```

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
| `upstream.username` | required | the mailbox's login name, usually its address |
| `upstream.auth.mechanism` | required | `xoauth2` or `login`; see [Logging in to the mail server](#logging-in-to-the-mail-server) |
| `upstream.auth.source` | required | a secret source: `{ type: oauth2, ... }`, `{ type: env, ... }` or `{ type: file, ... }` |
| `writes` | `[]` | the mailboxes the agent may `APPEND` to, each with its checks; empty means fully read-only |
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
| `cache_entries` | `10000` | decisions kept, keyed by message content |

`listeners.imap.accounts.<name>.writes[]`:

| field | default | meaning |
|---|---|---|
| `mailbox` | required | the mailbox name exactly as the server lists it |
| `flags` | `[]` | flags every stored message gets (`\Seen`, `\Answered`, `\Flagged`, `\Deleted`, `\Draft`, or keywords); the agent's own flags and date are ignored |
| `checks.categories` | required | yes/no questions a message must pass, written like `filter.categories`; `[]` for none. Any category needs a `system_one` classifier |
| `checks.max_bytes` | `262144` | |
| `checks.allow_attachments` | `false` | |
| `checks.codes` | `true` | refuse text containing something shaped like a sign-in code |
| `checks.card_numbers` | `true` | refuse text containing a payment card number |

There are no default checks: each location names its own, because what is safe to save as a
draft is not necessarily what is safe to file elsewhere.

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
* `APPEND` to a mailbox listed under `writes` only, after that location's checks. A message
  is refused, never altered, when it is too large, has attachments, contains a code or card
  number, or one of the location's categories triggers; an unavailable or failing model
  refuses too. The refusal names what to remove and never quotes the message. Stored
  messages get the location's `flags`.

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
* `OAUTHBEARER` (RFC 7628) is not supported; every major provider that offers it also offers
  `XOAUTH2`.
* A token the server rejects before it expires (revoked, say) keeps failing until it expires
  or `marshal serve` restarts, as for other OAuth2 sources.
