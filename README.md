# bot-marshal

An egress firewall for AI agents, coding bots, and other untrusted automation.

An agent on a developer machine or in CI has unrestricted outbound access. It can exfiltrate
secrets, fetch and execute arbitrary content, or be steered by a prompt injection into
contacting attacker infrastructure. Firewall rules are too coarse to help: agents legitimately
need GitHub, npm, PyPI and LLM APIs, and those same hosts are exfiltration channels. The
boundary has to understand HTTP, not just IPs.

`bot-marshal` is a single binary that agent traffic is pointed at. It enforces default-deny
egress with per-request policy, puts real credentials on requests at the boundary — minting
short-lived OAuth2 tokens itself where that is what the API wants — so the agent never holds
them, produces a complete audit trail, and does not break streaming. It can also give an agent
filtered, read-only access to a mailbox over IMAP, withholding sign-in, identity and other
restricted mail, and run a System One decision model in its own process to judge that mail and
to answer other local programs and agents.

Conceptually indebted to [iron-proxy](https://github.com/paradigmxyz/iron-proxy); an
independent Rust implementation rather than a port.

## Try it

```bash
brew install gregbacchus/tap/bot-marshal

mkdir -p ~/.config/bot-marshal
cat > ~/.config/bot-marshal/config.yaml <<'CFG'
tls:
  ca_cert: "~/.config/bot-marshal/ca.crt"
  ca_key: "~/.config/bot-marshal/ca.key"
profile:
  default_action: deny
  policy:
    - layer: allowlist
      allow: { domains: ["api.github.com"] }
      on_match: allow
      on_miss: pass
CFG

marshal config check
marshal ca init
marshal serve --listen 127.0.0.1:8080
```

```bash
# allowed
curl --cacert ~/.config/bot-marshal/ca.crt -x http://127.0.0.1:8080 https://api.github.com/zen
# 403, with a body saying which layer refused and why
curl --cacert ~/.config/bot-marshal/ca.crt -x http://127.0.0.1:8080 https://example.com/
```

Then read **[Getting started](docs/getting-started.md)** for the walkthrough, and
**[Concepts](docs/concepts.md)** for the model everything else assumes.

## Documentation

Full documentation lives in **[docs/](docs/)**, published at
**<https://bot-marshal.sh/>**.

| | |
|---|---|
| [Getting started](docs/getting-started.md) | build, configure, first request |
| [Concepts](docs/concepts.md) | capture → identity → policy chain → transforms → audit |
| [CLI](docs/cli.md) | every subcommand and flag |
| [Configuration](docs/configuration/) | [profiles](docs/configuration/profiles.md) · [policy layers](docs/configuration/policy-layers.md) · [bundles](docs/configuration/bundles.md) · [transforms](docs/configuration/transforms.md) · [identity](docs/configuration/identity.md) · [bind groups](docs/configuration/bind-groups.md) · [LLM routing](docs/configuration/llm-routing.md) · [Decision APIs](docs/configuration/decision-apis.md) · [OAuth2](docs/configuration/oauth2.md) · [secret injection examples](docs/configuration/secret-injection-examples.md) · [mailbox access](docs/configuration/mail.md) · [embedded decision models](docs/configuration/decision-models.md) |
| [Capture](docs/capture.md) | explicit proxy, DNS resolver limitations |
| [Troubleshooting](docs/troubleshooting.md) | startup, trust, identity and OAuth failures |
| [Observability](docs/observability.md) | logs, audit trail, metrics |
| [Operations](docs/operations.md) | management API, hot reload, warn-mode rollout |
| [Production](docs/production.md) | dedicated service user, systemd |
| [Roadmap](docs/roadmap.md) | what is built, what deliberately is not |
| [Architecture decisions](docs/adr/) | why the design is the way it is |

## How it works, briefly

```
                 ┌── explicit: CONNECT / SOCKS5 ──┐
 agent traffic ──┤                                ├──► identity ──► profile
                 └── Unix HTTP proxy forwarder ───┘                    │
                                                                       ▼
                    ┌──────────── policy chain (decides WHETHER) ───────────┐
                    │ denylist → allowlist → rules → mcp → dlp → judge      │
                    │ each: ALLOW | DENY | PASS(+evidence); first wins      │
                    │ all PASS ⇒ profile.default_action                     │
                    └───────────────────────┬───────────────────────────────┘
                                 DENY ─► 403│ ALLOW
                                            ▼
                              transforms (decide HOW) ──► upstream guard ──► audit
```

* **Identity is derived from the connection, never asserted by the client.** A kernel-supplied
  uid cannot be forged; a `Proxy-Authorization` header trivially can, and the resolvers are
  ranked accordingly.
* **Default-deny lives in `default_action`,** the terminal applied when every layer passed.
  Turning it off requires an explicit acknowledgement in config.
* **Ordering is semantic.** A denylist at position 1 beats a later LLM approval by being first.
* **Bodies stream by default.** A transform that needs buffering must declare it, and that
  declaration is what makes SSE, WebSockets and large uploads work.
* **Interception is mandatory.** A plain relay cannot enforce per-request policy, and cannot
  even guarantee the client reaches the host it claimed — see
  [Concepts](docs/concepts.md#why-interception-is-mandatory).
* **Credentials are obtained at the boundary, not just held there.** For OAuth2 the proxy mints
  and refreshes tokens itself, so what an agent could steal is a request that already worked,
  never a credential it can reuse — see
  [secret injection examples](docs/configuration/secret-injection-examples.md).

## Repository layout

```
crates/              sixteen crates; marshal-core holds the traits and depends on no other
config/              a fuller example config, with profiles/, bundles/ and transforms/
examples/docker/     compose: two explicit-proxy clients with source-address identity, and
                     Dockerfile.decision, the images with ONNX Runtime and the decision model
examples/kubernetes/ marshal as a Deployment, with an agent pod and the network policy around it
docs/                documentation, including architecture decision records
scripts/             checks CI runs that aren't cargo's
site/                the published documentation site, built from docs/
```

`AGENTS.md` covers working on this codebase.

## Developing

Build the binary from the repository and give it a shell-local alias:

```bash
cargo build --release
alias marshal=./target/release/marshal
```

Merges to `main` with a release-worthy Conventional Commit ([`fix:`/`feat:`/a breaking `!`](AGENTS.md))
are bumped, tagged, and released automatically by [the version workflow](.github/workflows/version.yml):
[cocogitto](https://github.com/cocogitto/cocogitto) computes the next version from commit history,
updates `CHANGELOG.md` and the workspace version, commits and tags directly on `main` — no bot pull
request, so there's nothing to review or approve before it runs — and dispatches
[the release workflow](.github/workflows/release.yml), which publishes prebuilt macOS and Linux
archives to GitHub and updates `gregbacchus/homebrew-tap`.

Cocogitto only reads git history and edits text; unlike release-plz, it never runs `cargo package`,
so it doesn't need every internal crate to carry a crates.io-resolvable version — the reason this
project moved off release-plz. See `cog.toml` for the version-bump hooks and [`docs/adr/`](docs/adr/)
if this decision needs revisiting.

The tap repository must exist, and this repository needs two fine-grained personal access token
Actions secrets:

* `RELEASE_PLZ_TOKEN`: Contents write access to this repository, so the version workflow can push
  the bump commit and tag directly to `main`. Without it, it falls back to `GITHUB_TOKEN`, whose
  pushes don't trigger other workflows — including the tag-triggered release build.
* `HOMEBREW_TAP_TOKEN`: Contents write access to `gregbacchus/homebrew-tap`.

Keeping these tokens separate limits each one to a single repository. To change the generated
release workflow, edit `dist-workspace.toml` and run `dist generate`. Pull requests build only
`x86_64-unknown-linux-gnu`, as a compile check — a hand-edit in `release.yml`, since dist has no
config for a narrower pull-request-only target list. Only a pushed tag builds every target and
publishes artifacts and updates the tap.
