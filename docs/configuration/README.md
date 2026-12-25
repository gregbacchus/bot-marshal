# Configuration

The config file is YAML. `marshal config check` validates it and is worth running before
every restart. Each file must contain one YAML document. Duplicate mapping keys are rejected,
including inside arbitrary values such as MCP argument constraints. Remove duplicates rather
than relying on the last value to win. The `<<` key is not expanded as a YAML merge. YAML parse
errors report the file and, when available, the line and column without echoing input values.

* [Profiles](profiles.md) — the unit of policy; embedded vs named, warn mode.
* [Policy layers](policy-layers.md) — `denylist`, `allowlist`, `rules`, `dlp`, `mcp`, `judge`.
* [Bundles](bundles.md) — named, reusable allow-lists.
* [Bind groups](bind-groups.md) — named, reusable `--isolation netns` bind paths.
* [Transforms](transforms.md) — header setting/filtering, secret injection, response rewriting.
* [LLM routing](llm-routing.md) — model aliases, OpenAI/Anthropic translation and native decision routing.
* [Decision APIs](decision-apis.md) — native decision judging and agent routing.

* [OAuth2 credentials](oauth2.md) — grants, private-key auth, and an agent-driven flow marshal captures in band.
* [Secret injection examples](secret-injection-examples.md) — worked configs for OpenAI, Anthropic, OpenRouter, Claude Code, Codex, GitHub, and others.
* [Identity](identity.md) — which agent is connecting, and `marshal run`.
* [Mailbox access](mail.md) — the filtering IMAP listener: read-only mail for agents, with restricted messages withheld.
* [Embedded decision models](decision-models.md) — a System One model run inside marshal: pinned, hashed files, CPU/GPU/NPU, and a `/v1/systemone` endpoint for local programs and agents.

The `-laya-q8` container image enables its
[embedded decision model](decision-models.md#in-the--laya-q8-image) without a `decision:` block.

Judge providers use `dialect: openai`, `anthropic`, or `system_one`. There is no `type`
field. When migrating older chat configs, rename `provider.type` to `provider.dialect`.
For old native providers, set `dialect: system_one` and supply the service origin explicitly
through `base_url`. If migrating from a mechanism-plus-dialect config, remove `type` and
keep `dialect`. There are no legacy provider aliases.

## Durations

Duration fields accept Jiff's friendly syntax, such as `15m`, `1h 30m`, and `1.5h`,
including bare `0`, or ISO 8601 durations such as `PT1H30M` and `P1DT2H`. They represent
nonnegative elapsed time, not calendar arithmetic: a day is 24 hours, a week seven days,
a month 30.44 days, and a year 365.25 days. Invalid, negative, and out-of-range durations
are rejected. Jiff imposes bounds on individual units as well as the total.

When migrating from the earlier duration parser, use `1month` instead of `1M`; fractional
calendar units such as `0.5day` and `0.5month`, and repeated units such as `1s 1s` or
`1minute 2minutes`, are no longer accepted. Write `12h`, `365h 16m 48s`, `2s`, and `3m`
respectively. Other accepted syntax may also differ from the previous parser.

## Where the config lives

With no `--config`, bot-marshal looks in `$XDG_CONFIG_HOME/bot-marshal/config.yaml` — usually
`~/.config/bot-marshal/config.yaml`. That is the right default for a normal user running this
interactively (`ca init`, `marshal run`, trying things out) and the wrong one for a
long-running service: **pass `--config` explicitly there.** A conventional system layout looks
like `/etc/bot-marshal/config.yaml`, with the profile, bundle and transform directories and
any secret files it references kept alongside — see [Production](../production.md).

`~/` at the start of a path (`tls.ca_cert`, `tls.upstream_ca_certs` entries, secret `file`
source paths) expands against `$HOME`. Nothing else is expanded — no `~user/`, no environment
variable substitution inside a path string.

## The base file

```yaml
listeners:
  explicit:
    listen: "127.0.0.1:8080"                   # CONNECT and SOCKS5, protocol sniffed
    # or a list — ["127.0.0.1:8080", "127.0.0.1:8081"] — for `listener_port` identity
    unix_socket: "/run/user/1000/marshal.sock" # unlocks SO_PEERCRED identity
  dns:
    enabled: false
    listen: "127.0.0.1:5353"
    proxy_ip: "127.0.0.1"
    passthrough: ["*.internal.corp", "localhost"]
  management:
    listen: "127.0.0.1:9092"
    api_key_env: "MARSHAL_MANAGEMENT_KEY"

tls:
  ca_cert: "~/.config/bot-marshal/ca.crt"
  ca_key: "~/.config/bot-marshal/ca.key"
  cert_cache_size: 1000
  leaf_expiry_hours: 72
  passthrough: []          # hosts never intercepted (certificate-pinned clients)

upstream:
  deny_cidrs:              # checked against every resolved IP, after DNS and before connect
    - "169.254.0.0/16"     # link-local, incl. cloud metadata endpoints
    - "127.0.0.0/8"
    - "::1/128"
  allow_private: false
  max_response_bytes: 0

state_dir: "~/.local/state/bot-marshal"   # optional; only OAuth2 enrolment needs it
env_file: false          # optional; disable file loading here — see the default below

profile:                   # the embedded fallback — required, see Profiles
  default_action: deny
  request_transforms:
    set_headers:
      Accept: "application/json"
      Accept-Encoding: "identity"
    # Native decision routing also uses llm_router with dialect: system_one; see Decision APIs.
    # llm_router:             # optional; see LLM routing for the full model-map example
    #   listen: [{ dialect: openai, hosts: ["llm.local"] }]
    #   models:
    #     fast: { model: "gpt-5-mini", dialect: openai, host: "api.openai.com" }
  response_transforms:
    body:
      - transform: limit
        max_bytes: 262144
        on_oversize: { action: fail }

identities:                # see Identity
  resolvers: []
  unidentified:
    action: allow_with_profile
```

`listeners.dns` is covered in [Capture](../capture.md); `listeners.management` in
[Operations](../operations.md).

## Splitting across files

The base config has exactly one embedded profile, `profile:` — the fallback applied to traffic
nobody could attribute. Every *named* profile lives one-per-file under a `profiles/` directory
next to the config file, and the same convention holds for `bundles/`, `bind-groups/` and
`transforms/`:

```
/etc/bot-marshal/
├── config.yaml           # listeners, tls, upstream, the embedded `profile:`, `identities:`
├── profiles/
│   ├── coding-agent.yaml # the filename is the profile's name
│   └── llm-agent.yaml
├── bundles/
│   ├── github.yaml
│   └── npm.yaml
├── bind-groups/
│   └── claude.yaml
└── transforms/
    └── default-headers.yaml
```

This is a **fixed convention, not an arbitrary include glob**. The filename is the name, and
each file's schema is scoped to that one thing, so a profile file structurally cannot also set
`tls:` / `listeners:` / anything else — `marshal config check` rejects a stray field there as
a parse error, not a silent no-op.

### Relocating the directories

`profiles_path` / `bundles_path` / `bind_groups_path` / `transforms_path` rename or relocate
any of the four, if the default name next to the config file doesn't fit — a bundle set shared
outside this config's own tree, for instance:

```yaml
profiles_path: "agent-profiles"                         # relative to this file, like the default
bundles_path: "~/.config/bot-marshal/shared-bundles"    # ~/ expands against $HOME
bind_groups_path: "~/.config/bot-marshal/shared-binds"  # ~/ expands against $HOME
```

Relocating a directory doesn't loosen anything: a file found there is still deserialised as
nothing but a profile, bundle, bind group, or transform bundle, so the same structural
guarantees apply regardless of where the path points.

## The env file

Most credentials are named rather than written into the config — `source: { type: env, var:
SERVICE_API_KEY }` — which leaves the variable itself to be set somehow. `env_file:` is the
somehow: a `KEY=value` file, resolved against the config file's own directory, read at startup.

```yaml
env_file: true            # the default: loaded if it exists, ignored if not
```

Or require a named file:

```yaml
env_file: "secrets.env"   # a named file — must exist, or startup fails
```

Or disable file loading:

```yaml
env_file: false           # load nothing
```

```bash
# /etc/bot-marshal/.env — chmod 600, and never committed
SERVICE_API_KEY=sk-live-abc123
export GIT_TOKEN=ghp_xyz789
```

It feeds every variable **named by the config**: `env` secret sources (including each source
inside a `sigv4` or `oauth2` block), `judge.api_key_env`, `listeners.management.api_key_env`,
and an OAuth2 `password_env`. `marshal config check` reports how many variables it contributed.

Three properties are worth knowing, and are covered by
[ADR-0033](../adr/0033-the-env-file-is-an-overlay-not-the-environment.md):

* **The real environment wins.** A variable that is already set is left alone, so
  `SERVICE_API_KEY=… marshal serve` and systemd's `Environment=` still override the file — which
  is how you apply a rotated token without editing it. `config check` prints how many of the
  file's variables were already set, since that is the reason a freshly edited file can appear
  to have no effect.
* **An agent never sees it.** The file is *not* loaded into marshal's process environment, so
  nothing `marshal run` launches inherits it. That is the whole point of injecting credentials
  at the boundary; a `.env` that leaked into the agent would undo it.
* **It configures marshal, not the request path.** It cannot set a variable for an upstream, a
  transform, or anything a dependency reads on its own.

It is read once at startup: [`POST /v1/reload`](../operations.md#hot-reload) rebuilds the
configuration but does not re-read the env file, so a changed `.env` needs a restart. `chmod 600`
it — marshal warns at startup if other local users can read it.

### The file's syntax

Deliberately minimal, because these values are credentials and every convenience is a way to
mangle one silently:

| | |
|---|---|
| `KEY=value` | optionally prefixed `export `; names are letters, digits and underscores, not starting with a digit |
| `# comment` | a whole-line comment only — **there are no inline comments**, so `KEY=hunter2#1` has a `#` in the value |
| `KEY=  value  ` | surrounding whitespace is trimmed; the value is otherwise verbatim |
| `KEY='value'` | literal, no escapes at all |
| `KEY="value"` | understands `\n`, `\r`, `\t`, `\\` and `\"`, and nothing else |
| `KEY=${OTHER}` | **not** interpolated — that is a value containing a dollar sign |

A later line wins over an earlier one with the same name. Anything else — an unterminated quote,
a line that is not an assignment, text after a closing quote — is an error naming the file and
line, rather than a guess about what was meant.

### Trusting a private CA

`tls.upstream_ca_certs` adds roots on top of the public ones. It applies to **both** kinds of
outbound connection marshal makes: proxied traffic on an agent's behalf, and calls marshal
makes as itself — an OAuth2 token endpoint, an LLM judge. An operator who says "trust this CA"
means both; trusting it for one and not the other would be a distinction with nothing behind it.

### `state_dir`

Everything above is configuration marshal is *given*. `state_dir` is the one directory marshal
*owns*: where it keeps state it produced itself, which today means OAuth2 refresh tokens
obtained by enrolment. Same resolution rules as the paths above — relative to this file, `~/`
expands against `$HOME`.

```yaml
state_dir: "~/.local/state/bot-marshal"   # a service would use /var/lib/bot-marshal
```

Leave it unset and marshal persists nothing: every credential it mints lives only as long as
the process, which is fine for `grant: client_credentials` and `grant: refresh_token` and
makes the interactive OAuth2 grants unusable — those are refused at startup rather than at the
first request.

The directory holds live credentials, so marshal creates it `0700` and each file `0600`, and
**refuses to use a directory anyone else can read** rather than quietly tightening it: a
refresh token that has already been readable by another local user wants re-enrolling, not
locking down after the fact.

Changing `state_dir` takes effect on restart, not on reload — moving live credentials to a new
directory underneath a running process would be worse than making the operator say when.

## What gets written to disk

| what | where | notes |
|---|---|---|
| CA certificate | `tls.ca_cert` | created by `ca init`; world-readable is fine, it is a certificate |
| CA private key | `tls.ca_key` | created by `ca init` at mode `0600`; whoever holds it can impersonate every site the agent talks to |
| Unix socket | `listeners.explicit.unix_socket` | recreated on every start — a leftover socket from a previous run is removed automatically, never left to block a restart |
| Audit log | `--audit-log <path>`, optional | JSON lines, append mode, created if missing; never truncated or rotated by bot-marshal itself |
| Discovered transform bundle | `<transforms_path>/<name>.yaml` | bootstrap login writes it if absent; edit the API host before attaching it to a profile |
| OAuth2 refresh tokens | `<state_dir>/oauth/<name>.json`, optional | mode `0600` in a `0700` directory; written by `marshal secrets oauth login` and rewritten whenever a provider rotates the token |

Bootstrap discovery is configuration written by a CLI command; `serve` does not update it. There is no database and no cache directory — `/v1/identities` and
`/v1/metrics` counters, the judge's response cache, and OAuth2 *access* tokens all live in
memory and reset on restart. Files a `file`-type secret source or a `tls.upstream_ca_certs`
entry points at are read, never written.
