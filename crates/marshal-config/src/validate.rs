//! Configuration validation.
//!
//! Two checks here are load-bearing rather than cosmetic:
//!
//! * a profile may not default to `allow` without an explicit acknowledgement — that field is
//!   the whole default-deny guarantee;
//! * an expensive layer placed before a cheap one is flagged, because the cost of that
//!   mistake is invisible until the latency bill arrives.

use marshal_core::Decision;

use crate::model::Config;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

#[derive(Debug, Clone)]
pub struct Diagnostic {
    pub severity: Severity,
    /// Dotted path to the offending item, e.g. `profiles.coding-agent.policy[2]`.
    pub location: String,
    pub message: String,
}

impl std::fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let tag = match self.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        write!(f, "{tag}: {}: {}", self.location, self.message)
    }
}

/// Returns every problem found. An empty result means the config is usable.
pub fn validate(cfg: &Config) -> Vec<Diagnostic> {
    let mut out = Vec::new();

    // The embedded fallback ("profile:") and every named one ("profiles.<name>") get the same
    // checks — it has no name of its own, so `at` is just the top-level key here rather than
    // a `profiles.` path.
    check_profile(cfg, "profile", &cfg.profile, &mut out);
    for (name, profile) in &cfg.profiles {
        check_profile(cfg, &format!("profiles.{name}"), profile, &mut out);
    }
    for (name, bundle) in &cfg.transforms {
        check_request_headers(&format!("transforms.{name}"), &bundle.request_transforms, &mut out);
        check_llm_router(
            &format!("transforms.{name}.request_transforms.llm_router"),
            &bundle.request_transforms.llm_router,
            &mut out,
        );
        check_header_filter(
            &format!("transforms.{name}.request_transforms.headers"),
            &bundle.request_transforms.headers,
            &mut out,
        );
        check_header_filter(
            &format!("transforms.{name}.response_transforms.headers"),
            &bundle.response_transforms.headers,
            &mut out,
        );
    }

    check_decision(cfg, &mut out);

    if let Some(explicit) = &cfg.listeners.explicit
        && explicit.listen.is_empty()
    {
        out.push(Diagnostic {
            severity: Severity::Error,
            location: "listeners.explicit.listen".into(),
            message: "empty — at least one address is needed, or omit `explicit:` entirely \
                      to use its default"
                .into(),
        });
    }

    // Resolvers must name profiles that exist, or a matching connection resolves to nothing
    // and falls through to the fallback — silently, and under the wrong policy.
    for (i, resolver) in cfg.identities.resolvers.iter().enumerate() {
        let at = format!("identities.resolvers[{i}]");
        let referenced: Vec<&String> = match resolver {
            crate::model::ResolverConfig::ProxyAuth { credentials } => {
                credentials.iter().map(|c| &c.profile).collect()
            }
            crate::model::ResolverConfig::SourceIp { map } => {
                map.iter().map(|e| &e.profile).collect()
            }
            crate::model::ResolverConfig::PeerCred { enrich, map } => {
                if !*enrich && map.iter().any(|e| e.cgroup.is_some()) {
                    out.push(Diagnostic {
                        severity: Severity::Error,
                        location: format!("{at}.enrich"),
                        message: "this resolver matches on `cgroup` but has `enrich: false`, \
                                  so the cgroup is never read and those entries can never \
                                  match"
                            .into(),
                    });
                }
                if !*enrich && map.iter().any(|e| e.gid.is_some() || e.groupname.is_some()) {
                    out.push(Diagnostic {
                        severity: Severity::Warning,
                        location: format!("{at}.enrich"),
                        message: "this resolver matches on `gid`/`groupname` with \
                                  `enrich: false`: the kernel supplies gid directly for a Unix \
                                  socket connection, but a TCP connection's gid can only be \
                                  read via `enrich: true` — without it, these entries only \
                                  ever match over the Unix listener"
                            .into(),
                    });
                }
                for (i, e) in map.iter().enumerate() {
                    if e.uid.is_some() && e.username.is_some() {
                        out.push(Diagnostic {
                            severity: Severity::Error,
                            location: format!("{at}.map[{i}]"),
                            message: "`uid` and `username` both set — they resolve to the \
                                      same thing, so name only one"
                                .into(),
                        });
                    }
                    if e.gid.is_some() && e.groupname.is_some() {
                        out.push(Diagnostic {
                            severity: Severity::Error,
                            location: format!("{at}.map[{i}]"),
                            message: "`gid` and `groupname` both set — they resolve to the \
                                      same thing, so name only one"
                                .into(),
                        });
                    }
                    if e.uid.is_none()
                        && e.username.is_none()
                        && e.gid.is_none()
                        && e.groupname.is_none()
                        && e.cgroup.is_none()
                    {
                        out.push(Diagnostic {
                            severity: Severity::Error,
                            location: format!("{at}.map[{i}]"),
                            message: "none of `uid`, `username`, `gid`, `groupname`, `cgroup` \
                                      is set — this entry can never match anything"
                                .into(),
                        });
                    }
                }
                map.iter().map(|e| &e.profile).collect()
            }
            crate::model::ResolverConfig::Run => Vec::new(),
            crate::model::ResolverConfig::ListenerPort { map } => {
                // A port this resolver names but nothing binds can never match — silently,
                // since the resolver just falls through like any other miss. Worth catching
                // here rather than as a mysteriously-unattributed connection later.
                let bound: Vec<u16> = cfg
                    .listeners
                    .explicit
                    .iter()
                    .flat_map(|e| &e.listen)
                    .filter_map(|addr| addr.rsplit(':').next()?.parse().ok())
                    .collect();
                for (i, e) in map.iter().enumerate() {
                    if !bound.contains(&e.port) {
                        out.push(Diagnostic {
                            severity: Severity::Warning,
                            location: format!("{at}.map[{i}].port"),
                            message: format!(
                                "port {} is not one of listeners.explicit.listen's addresses \
                                 ({bound:?}); this entry can never match",
                                e.port
                            ),
                        });
                    }
                }
                map.iter().map(|e| &e.profile).collect()
            }
        };
        for profile in referenced {
            if !cfg.profiles.contains_key(profile) {
                out.push(Diagnostic {
                    severity: Severity::Error,
                    location: at.clone(),
                    message: format!("names unknown profile `{profile}`"),
                });
            }
        }
    }

    // `profile: None` means "use the embedded `profile:`" — always valid, since that's
    // required to exist. Only an explicit override needs checking.
    if let Some(u) = &cfg.identities.unidentified
        && let Some(name) = &u.profile
        && !cfg.profiles.contains_key(name)
    {
        out.push(Diagnostic {
            severity: Severity::Error,
            location: "identities.unidentified.profile".into(),
            message: format!("unknown profile `{name}`"),
        });
    }

    out
}

fn check_profile(
    cfg: &Config,
    at: &str,
    profile: &crate::model::Profile,
    out: &mut Vec<Diagnostic>,
) {
    check_request_headers(at, &profile.request_transforms, out);
    check_llm_router(
        &format!("{at}.request_transforms.llm_router"),
        &profile.request_transforms.llm_router,
        out,
    );
    check_header_filter(
        &format!("{at}.request_transforms.headers"),
        &profile.request_transforms.headers,
        out,
    );
    check_header_filter(
        &format!("{at}.response_transforms.headers"),
        &profile.response_transforms.headers,
        out,
    );

    if profile.default_action == Decision::Allow && !profile.i_understand_this_is_allow_by_default {
        out.push(Diagnostic {
            severity: Severity::Error,
            location: format!("{at}.default_action"),
            message: "default_action is `allow`, which disables default-deny for every \
                          request that reaches the end of the chain. Set \
                          `i_understand_this_is_allow_by_default: true` to confirm this is \
                          deliberate."
                .into(),
        });
    }

    // Warn mode is a rollout tool, not a setting to forget about. Saying so on every
    // `config check` is the cheapest way to stop a profile living there indefinitely
    // while somebody believes it is enforcing.
    if profile.mode == crate::model::Mode::Warn {
        out.push(Diagnostic {
            severity: Severity::Warning,
            location: format!("{at}.mode"),
            message: "this profile is in WARN mode: refusals are recorded but every \
                          request is forwarded. Audit records carry `would_deny: true`; use \
                          them to build the allowlist, then set `mode: enforce`."
                .into(),
        });
    }

    if profile.policy.is_empty() {
        out.push(Diagnostic {
            severity: Severity::Warning,
            location: format!("{at}.policy"),
            message: format!(
                "empty policy chain; every request falls through to default_action \
                     (`{:?}`)",
                profile.default_action
            ),
        });
    }

    // Cost ordering: cheapest first.
    let mut highest_seen = None;
    for (i, layer) in profile.policy.iter().enumerate() {
        if let crate::layer::LayerConfig::Judge(judge) = layer {
            match &judge.provider {
                crate::layer::Provider::SystemOne { min_confidence, .. }
                    if !min_confidence.is_finite() || !(0.0..=1.0).contains(min_confidence) =>
                {
                    out.push(Diagnostic {
                        severity: Severity::Error,
                        location: format!("{at}.policy[{i}].provider.min_confidence"),
                        message: "must be a finite number between 0 and 1".into(),
                    });
                }
                _ => {}
            }
        }
        let cost = layer.cost();
        if let Some((prev_cost, prev_name)) = highest_seen
            && cost < prev_cost
        {
            out.push(Diagnostic {
                severity: Severity::Warning,
                location: format!("{at}.policy[{i}]"),
                message: format!(
                    "`{}` ({cost:?}) is placed after `{prev_name}` ({prev_cost:?}); \
                         ordering layers cheapest-first avoids paying for the expensive one \
                         on requests the cheap one could have decided",
                    layer.name()
                ),
            });
        }
        if highest_seen.is_none_or(|(prev, _)| cost > prev) {
            highest_seen = Some((cost, layer.name()));
        }
    }

    // An unconditional terminal verdict makes everything after it dead config. This is
    // easy to write by accident: an allowlist with `on_match: allow` reads like "permit
    // these hosts", but in a short-circuiting chain it also means "and skip every check
    // that follows". Use `on_match: pass` when later layers should still run.
    let mut terminal_at: Option<(usize, &str)> = None;
    for (i, layer) in profile.policy.iter().enumerate() {
        if let Some((terminal_index, culprit)) = terminal_at {
            out.push(Diagnostic {
                    severity: Severity::Warning,
                    location: format!("{at}.policy[{i}]"),
                    message: format!(
                        "`{}` is unreachable for allowed requests: `{culprit}` at policy[{terminal_index}] \
                         returns a terminal ALLOW on match, which stops the chain. Set that \
                         layer's `on_match` to `pass` if later layers should still run.",
                        layer.name()
                    ),
                });
            break;
        }
        if let crate::layer::LayerConfig::Allowlist { on_match, .. } = layer
            && *on_match == crate::layer::Outcome::Allow
        {
            terminal_at = Some((i, layer.name()));
        }
    }

    // Body transforms force the whole response into memory. That is a real behaviour
    // change, not a detail: an SSE or WebSocket response cannot survive it, so the
    // operator should be told rather than discovering it when an agent's stream stalls.
    for (i, t) in profile.response_transforms.body.iter().enumerate() {
        if let crate::model::BodyTransform::Limit {
            max_bytes,
            on_oversize: crate::model::ResponseOversizeAction::Replace { body },
        } = t
            && body.len() > *max_bytes
        {
            out.push(Diagnostic {
                severity: Severity::Error,
                location: format!("{at}.response_transforms.body[{i}].on_oversize.body"),
                message: format!(
                    "replacement is {} bytes but max_bytes is {max_bytes}; the replacement \
                     must fit the limit it enforces",
                    body.len()
                ),
            });
        }
        if !matches!(t, crate::model::BodyTransform::Limit { .. }) {
            out.push(Diagnostic {
                severity: Severity::Warning,
                location: format!("{at}.response_transforms.body[{i}]"),
                message: format!("`{}` is not implemented; serve refuses this profile. Remove the transform to make the profile runnable", t.name()),
            });
            continue;
        }
        out.push(Diagnostic {
            severity: Severity::Warning,
            location: format!("{at}.response_transforms.body[{i}]"),
            message: format!(
                "`{}` buffers the response body (up to {} bytes), so responses it \
                     applies to cannot stream; scope it away from SSE and WebSocket \
                     endpoints",
                t.name(),
                t.max_bytes()
            ),
        });
    }

    // Bundle references must resolve.
    for (i, layer) in profile.policy.iter().enumerate() {
        let bundles = match layer {
            crate::layer::LayerConfig::Allowlist { allow, .. } => &allow.bundles,
            crate::layer::LayerConfig::Denylist { deny } => &deny.bundles,
            _ => continue,
        };
        for b in bundles {
            if !cfg.bundles.contains_key(b) {
                out.push(Diagnostic {
                    severity: Severity::Error,
                    location: format!("{at}.policy[{i}]"),
                    message: format!("references unknown bundle `{b}`"),
                });
            }
        }
    }

    // Bind group references must resolve, same as bundle references above.
    for b in &profile.sandbox.bind_groups {
        if !cfg.bind_groups.contains_key(b) {
            out.push(Diagnostic {
                severity: Severity::Error,
                location: format!("{at}.sandbox.bind_groups"),
                message: format!("references unknown bind group `{b}`"),
            });
        }
    }

    if !profile.transforms.is_empty() {
        let has_inline_request = profile.request_transforms.headers.is_some()
            || !profile.request_transforms.set_headers.is_empty()
            || !profile.request_transforms.secrets.is_empty()
            || profile.request_transforms.llm_router.is_some();
        let has_inline_response = profile.response_transforms.headers.is_some()
            || !profile.response_transforms.body.is_empty();
        if has_inline_request || has_inline_response {
            out.push(Diagnostic {
                severity: Severity::Error,
                location: format!("{at}.transforms"),
                message: "set alongside request_transforms/response_transforms — use one \
                              or the other, not both"
                    .into(),
            });
        }

        let mut request_headers_from: Option<&str> = None;
        let mut response_headers_from: Option<&str> = None;
        let mut llm_router_from: Option<&str> = None;
        for name in &profile.transforms {
            let Some(bundle) = cfg.transforms.get(name) else {
                out.push(Diagnostic {
                    severity: Severity::Error,
                    location: format!("{at}.transforms"),
                    message: format!("references unknown transform bundle `{name}`"),
                });
                continue;
            };
            if bundle.request_transforms.headers.is_some() {
                if let Some(first) = request_headers_from {
                    out.push(Diagnostic {
                        severity: Severity::Error,
                        location: format!("{at}.transforms"),
                        message: format!(
                            "both `{first}` and `{name}` set request_transforms.headers — at \
                             most one bundle in the list may, since combining two allowlists \
                             silently would be a guess, not a decision"
                        ),
                    });
                }
                request_headers_from.get_or_insert(name);
            }
            if bundle.response_transforms.headers.is_some() {
                if let Some(first) = response_headers_from {
                    out.push(Diagnostic {
                        severity: Severity::Error,
                        location: format!("{at}.transforms"),
                        message: format!(
                            "both `{first}` and `{name}` set response_transforms.headers — at \
                             most one bundle in the list may, since combining two allowlists \
                             silently would be a guess, not a decision"
                        ),
                    });
                }
                response_headers_from.get_or_insert(name);
            }
            if bundle.request_transforms.llm_router.is_some() {
                if let Some(first) = llm_router_from {
                    out.push(Diagnostic {
                        severity: Severity::Error,
                        location: format!("{at}.transforms"),
                        message: format!(
                            "both `{first}` and `{name}` set request_transforms.llm_router — \
                             at most one bundle in the list may; combining two mapping tables \
                             silently would be a guess, not a decision"
                        ),
                    });
                }
                llm_router_from.get_or_insert(name);
            }
        }
    }
}

fn check_llm_router(
    location: &str,
    spec: &Option<crate::model::LlmRouterConfig>,
    out: &mut Vec<Diagnostic>,
) {
    let Some(spec) = spec else { return };
    let valid_host = |host: &str| {
        let ip_literal = host.parse::<std::net::IpAddr>().is_ok()
            || host
                .strip_prefix('[')
                .and_then(|h| h.strip_suffix(']'))
                .is_some_and(|h| h.parse::<std::net::IpAddr>().is_ok());
        !host.trim().is_empty()
            && host == host.trim()
            && !host.contains("://")
            && !host.contains('/')
            && !host.chars().any(char::is_whitespace)
            && (ip_literal || !host.contains(':'))
    };
    let valid_listen_path =
        |path: &str| path.starts_with('/') && !path.contains('?') && !path.contains('#');
    let valid_target_path = |path: &str| path.starts_with('/') && !path.contains('#');
    let mut endpoints = std::collections::BTreeMap::<(String, String), usize>::new();
    if spec.listen.is_empty() {
        out.push(Diagnostic {
            severity: Severity::Error,
            location: location.into(),
            message: "`listen` is empty — name at least one dialect and host the client \
                      CONNECTs to"
                .into(),
        });
    }
    for (i, listen) in spec.listen.iter().enumerate() {
        if listen.hosts.is_empty() {
            out.push(Diagnostic {
                severity: Severity::Error,
                location: format!("{location}.listen[{i}].hosts"),
                message: "empty — a listen entry needs at least one host".into(),
            });
        }
        for (j, host) in listen.hosts.iter().enumerate() {
            if !valid_host(host) {
                out.push(Diagnostic {
                    severity: Severity::Error,
                    location: format!("{location}.listen[{i}].hosts[{j}]"),
                    message: "must be a bare host name or IP literal, without a scheme, path, \
                              port, or surrounding whitespace"
                        .into(),
                });
            }
        }
        for (j, path) in listen.paths.iter().enumerate() {
            if !valid_listen_path(path) {
                out.push(Diagnostic {
                    severity: Severity::Error,
                    location: format!("{location}.listen[{i}].paths[{j}]"),
                    message: "must be an absolute path without a query or fragment".into(),
                });
            }
        }
        let paths: Vec<&str> = if listen.paths.is_empty() {
            vec![listen.dialect.default_chat_path()]
        } else {
            listen.paths.iter().map(String::as_str).collect()
        };
        for host in &listen.hosts {
            for path in &paths {
                let key = (host.trim_end_matches('.').to_ascii_lowercase(), (*path).to_owned());
                if let Some(first) = endpoints.insert(key, i) {
                    out.push(Diagnostic {
                        severity: Severity::Error,
                        location: format!("{location}.listen[{i}]"),
                        message: format!(
                            "duplicates a host/path endpoint already claimed by listen[{first}] — \
                             the inbound dialect would be ambiguous"
                        ),
                    });
                }
            }
        }
    }
    if spec.models.is_empty() {
        out.push(Diagnostic {
            severity: Severity::Error,
            location: format!("{location}.models"),
            message: "empty — map at least one inbound model name to an origin".into(),
        });
    }
    for (name, target) in &spec.models {
        let at = format!("{location}.models.{name}");
        if name.trim().is_empty() || name != name.trim() {
            out.push(Diagnostic {
                severity: Severity::Error,
                location: format!("{location}.models"),
                message: "contains an empty model name or one with surrounding whitespace".into(),
            });
        }
        if target.model.trim().is_empty() || target.model != target.model.trim() {
            out.push(Diagnostic {
                severity: Severity::Error,
                location: format!("{at}.model"),
                message: "must be non-empty and have no surrounding whitespace".into(),
            });
        }
        if !valid_host(&target.host) {
            out.push(Diagnostic {
                severity: Severity::Error,
                location: format!("{at}.host"),
                message: "must be a bare host name or IP literal, without a scheme, path, \
                          port, or surrounding whitespace"
                    .into(),
            });
        }
        if let Some(path) = &target.path
            && !valid_target_path(path)
        {
            out.push(Diagnostic {
                severity: Severity::Error,
                location: format!("{at}.path"),
                message: "must be an absolute path without a fragment".into(),
            });
        }
        if target.port == 0 {
            out.push(Diagnostic {
                severity: Severity::Error,
                location: format!("{at}.port"),
                message: "port 0 is not a usable origin".into(),
            });
        }
    }
    if spec.max_request_bytes == 0 {
        out.push(Diagnostic {
            severity: Severity::Error,
            location: format!("{location}.max_request_bytes"),
            message: "must be greater than zero — the router buffers the JSON body up to this \
                      cap"
            .into(),
        });
    }
    if spec.max_response_bytes == 0 {
        out.push(Diagnostic {
            severity: Severity::Error,
            location: format!("{location}.max_response_bytes"),
            message: "must be greater than zero — non-streaming JSON responses are buffered up \
                      to this cap for dialect translation"
                .into(),
        });
    }
}

/// `allow` and `deny` are two different default behaviors (default-deny vs default-allow), not
/// two lists that compose — setting both is almost certainly not what was meant, and setting
/// neither on a block that exists at all is the same "this does nothing" mistake in the other
/// direction.
fn check_header_filter(
    location: &str,
    spec: &Option<crate::model::HeaderFilterSpec>,
    out: &mut Vec<Diagnostic>,
) {
    let Some(spec) = spec else { return };
    match (spec.allow.is_empty(), spec.deny.is_empty()) {
        (false, false) => out.push(Diagnostic {
            severity: Severity::Error,
            location: location.into(),
            message: "both `allow` and `deny` are set — they are two different default \
                      behaviors (keep only what matches vs. drop only what matches), not two \
                      lists that combine. Use one or the other."
                .into(),
        }),
        (true, true) => out.push(Diagnostic {
            severity: Severity::Error,
            location: location.into(),
            message: "neither `allow` nor `deny` is set, so this header filter matches \
                      nothing and does nothing"
                .into(),
        }),
        _ => {}
    }
}

fn check_request_headers(
    at: &str,
    transforms: &crate::model::RequestTransforms,
    out: &mut Vec<Diagnostic>,
) {
    for (name, value) in &transforms.set_headers {
        let location = format!("{at}.request_transforms.set_headers.{name}");
        let Ok(parsed_name) = http::HeaderName::from_bytes(name.as_bytes()) else {
            out.push(Diagnostic {
                severity: Severity::Error,
                location,
                message: "invalid header name".into(),
            });
            continue;
        };
        if crate::model::request_header_is_managed(&parsed_name) {
            out.push(Diagnostic {
                severity: Severity::Error,
                location,
                message: format!("`{name}` is managed by the proxy and cannot be set"),
            });
        } else if http::HeaderValue::from_str(value).is_err() {
            out.push(Diagnostic {
                severity: Severity::Error,
                location,
                message: "invalid header value".into(),
            });
        }
    }
}

/// `decision:` and the mail classifiers that name its models.
fn check_decision(cfg: &Config, out: &mut Vec<Diagnostic>) {
    use crate::decision::{is_commit, is_contained_path, is_sha256};
    let mut error = |location: String, message: String| {
        out.push(Diagnostic { severity: Severity::Error, location, message });
    };
    let models: std::collections::BTreeSet<&str> = cfg
        .decision
        .as_ref()
        .map(|d| d.models.keys().map(String::as_str).collect())
        .unwrap_or_default();

    if let Some(imap) = &cfg.listeners.imap {
        for (name, account) in &imap.accounts {
            if let crate::mail::MailClassifierConfig::Embedded { model, .. } =
                &account.filter.classifier
                && !models.contains(model.as_str())
            {
                error(
                    format!("listeners.imap.accounts.{name}.filter.classifier.model"),
                    format!("no decision model named `{model}` under decision.models"),
                );
            }
        }
    }

    let Some(decision) = &cfg.decision else { return };
    if decision.models.is_empty() {
        error(
            "decision.models".into(),
            "empty — name at least one model; only the `-laya-q8` image bundles one".into(),
        );
    }
    if decision.runtime.threads == Some(0) {
        error("decision.runtime.threads".into(), "must be at least 1, or unset".into());
    }
    for (name, model) in &decision.models {
        let at = format!("decision.models.{name}");
        if model.dir.is_empty() {
            error(format!("{at}.dir"), "missing — the directory holding the checkpoint".into());
        }
        if model.files.is_empty() {
            error(format!("{at}.files"), "empty — list every file the model reads".into());
        }
        for (path, digest) in &model.files {
            if !is_contained_path(path) {
                error(
                    format!("{at}.files"),
                    format!("`{path}` must be a relative path inside `dir`, without `..`"),
                );
            }
            if !is_sha256(digest) {
                error(format!("{at}.files.{path}"), "must be a 64-character hex SHA-256".into());
            }
        }
        if !model.files.contains_key("model.onnx") {
            error(format!("{at}.files"), "must include `model.onnx`".into());
        }
        if model.concurrency == 0 {
            error(format!("{at}.concurrency"), "must be at least 1".into());
        }
        if model.max_state_chars == 0 {
            error(format!("{at}.max_state_chars"), "must be at least 1".into());
        }
        if model.timeout.is_zero() {
            error(format!("{at}.timeout"), "must be longer than zero".into());
        }
        if let Some(download) = &model.download {
            if !is_commit(&download.revision) {
                error(
                    format!("{at}.download.revision"),
                    "must be a full 40-character commit hash; branch and tag names move".into(),
                );
            }
            let repo_ok = download.repo.split('/').count() == 2
                && download.repo.split('/').all(|part| {
                    !part.is_empty()
                        && part.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
                        && part != "."
                        && part != ".."
                });
            if !repo_ok {
                error(format!("{at}.download.repo"), "must be `owner/name`".into());
            }
            if let Some(sub) = &download.subfolder
                && !is_contained_path(sub.trim_matches('/'))
            {
                error(format!("{at}.download.subfolder"), "must be a relative path".into());
            }
            let base = download.base_url.trim_end_matches('/');
            let loopback_http = base.strip_prefix("http://").is_some_and(|rest| {
                let host = rest.rsplit_once(':').map_or(rest, |(h, _)| h);
                host == "localhost"
                    || host
                        .trim_start_matches('[')
                        .trim_end_matches(']')
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback())
            });
            if !(base.starts_with("https://") || loopback_http) || base.matches('/').count() > 2 {
                error(
                    format!("{at}.download.base_url"),
                    "must be `https://host`, with no path".into(),
                );
            }
        }
    }
    if let Some(serve) = &decision.serve {
        if serve.listen.is_none() && serve.proxy_hosts.is_empty() {
            error(
                "decision.serve".into(),
                "set `listen`, `proxy_hosts`, or both; as written nothing is served".into(),
            );
        }
        if let Some(listen) = &serve.listen {
            match listen.parse::<std::net::SocketAddr>() {
                Ok(addr) if addr.ip().is_loopback() => {}
                Ok(_) => error(
                    "decision.serve.listen".into(),
                    "must be a loopback address: the endpoint speaks plain HTTP".into(),
                ),
                Err(_) => error("decision.serve.listen".into(), "must be `ip:port`".into()),
            }
        }
        for (i, host) in serve.proxy_hosts.iter().enumerate() {
            if host.is_empty()
                || host.contains(['/', ':', ' '])
                || host.parse::<std::net::IpAddr>().is_ok()
            {
                error(
                    format!("decision.serve.proxy_hosts[{i}]"),
                    "must be a host name, without a scheme, port or path".into(),
                );
            }
        }
        for (client, model) in &serve.models {
            if !decision.models.contains_key(model) {
                error(
                    format!("decision.serve.models.{client}"),
                    format!("no decision model named `{model}`"),
                );
            }
        }
        if serve.max_request_bytes == 0 {
            error("decision.serve.max_request_bytes".into(), "must be at least 1".into());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Profile, Unidentified, UnidentifiedAction};

    fn cfg_with(profile: Profile) -> Config {
        let mut cfg = Config::default();
        cfg.profiles.insert("p".into(), profile);
        cfg
    }

    #[test]
    fn allow_by_default_requires_acknowledgement() {
        let cfg = cfg_with(Profile { default_action: Decision::Allow, ..Default::default() });
        let d = validate(&cfg);
        assert!(d.iter().any(|d| d.severity == Severity::Error
            && d.location == "profiles.p.default_action"));

        let cfg = cfg_with(Profile {
            default_action: Decision::Allow,
            i_understand_this_is_allow_by_default: true,
            ..Default::default()
        });
        assert!(!validate(&cfg).iter().any(|d| d.location == "profiles.p.default_action"));
    }

    #[test]
    fn decision_models_are_checked_where_they_are_named() {
        let digest = "a".repeat(64);
        let decision: crate::decision::DecisionConfig = crate::from_yaml(&format!(
            "models:\n  laya:\n    dir: m\n    files: {{ model.onnx: {digest}, ../x: {digest}, a.json: nothex }}\n\
             \x20   download: {{ repo: owner/name, revision: main }}\n\
             serve: {{ listen: '0.0.0.0:1', proxy_hosts: ['https://x'], models: {{ laya: nope }} }}\n"
        ))
        .unwrap();
        let mut cfg = Config { decision: Some(decision), ..Default::default() };
        let errors: Vec<String> = validate(&cfg)
            .into_iter()
            .filter(|d| d.severity == Severity::Error)
            .map(|d| d.location)
            .collect();
        for expected in [
            "decision.models.laya.files",
            "decision.models.laya.files.a.json",
            "decision.models.laya.download.revision",
            "decision.serve.listen",
            "decision.serve.proxy_hosts[0]",
            "decision.serve.models.laya",
        ] {
            assert!(errors.iter().any(|e| e == expected), "{expected} not in {errors:?}");
        }

        let good: crate::decision::DecisionConfig = crate::from_yaml(&format!(
            "models:\n  laya:\n    dir: m\n    files: {{ model.onnx: {digest} }}\n\
             \x20   download: {{ repo: owner/name, revision: {} }}\n\
             serve: {{ listen: '127.0.0.1:11435', proxy_hosts: [systemone.marshal.internal] }}\n",
            "0".repeat(40)
        ))
        .unwrap();
        cfg.decision = Some(good);
        assert!(
            !validate(&cfg)
                .iter()
                .any(|d| d.severity == Severity::Error && d.location.starts_with("decision"))
        );
    }

    #[test]
    fn deny_by_default_needs_no_acknowledgement() {
        let cfg = cfg_with(Profile::default());
        assert!(!validate(&cfg).iter().any(|d| d.severity == Severity::Error));
    }

    #[test]
    fn a_terminal_allowlist_makes_later_layers_unreachable() {
        use crate::layer::{HostSet, LayerConfig, Outcome};
        let allow_terminal = LayerConfig::Allowlist {
            allow: HostSet::default(),
            on_match: Outcome::Allow,
            on_miss: Outcome::Pass,
        };
        let dlp = LayerConfig::Dlp {
            scan_request: true,
            scan_response: false,
            patterns: vec![],
            on_match: Outcome::Deny,
            annotate: Default::default(),
            max_body_bytes: 1024,
            on_oversize: Default::default(),
        };

        let bad = cfg_with(Profile {
            policy: vec![allow_terminal.clone(), dlp.clone()],
            ..Default::default()
        });
        assert!(
            validate(&bad)
                .iter()
                .any(|d| d.location == "profiles.p.policy[1]" && d.message.contains("unreachable")),
            "{:?}",
            validate(&bad)
        );

        // With `on_match: pass` the later layer does run, so there is nothing to warn about.
        let good = cfg_with(Profile {
            policy: vec![
                LayerConfig::Allowlist {
                    allow: HostSet::default(),
                    on_match: Outcome::Pass,
                    on_miss: Outcome::Deny,
                },
                dlp,
            ],
            ..Default::default()
        });
        assert!(!validate(&good).iter().any(|d| d.message.contains("unreachable")));
    }

    #[test]
    fn unimplemented_response_transforms_warn_that_serve_refuses_the_profile() {
        use crate::model::{BodyTransform, ResponseTransforms};
        let cfg = cfg_with(Profile {
            response_transforms: ResponseTransforms {
                headers: None,
                body: vec![BodyTransform::Redact {
                    patterns: vec!["github-pat".into()],
                    max_bytes: 4096,
                }],
            },
            ..Default::default()
        });
        let d = validate(&cfg);
        assert!(
            d.iter().any(|d| d.severity == Severity::Warning
                && d.location == "profiles.p.response_transforms.body[0]"
                && d.message.contains("not implemented")
                && d.message.contains("serve")
                && !d.message.contains("cannot stream")),
            "{d:?}"
        );
    }

    #[test]
    fn expensive_layer_before_cheap_one_warns() {
        use crate::layer::{HostSet, JudgeConfig, LayerConfig, Outcome, Provider};
        let judge = LayerConfig::Judge(Box::new(JudgeConfig {
            provider: Provider::Anthropic {
                model: "m".into(),
                api_key_env: "K".into(),
                max_tokens: None,
                base_url: None,
            },
            scope: vec![],
            prompt: "p".into(),
            cache: Default::default(),
            timeout: None,
            max_concurrent: 1,
            on_error: Default::default(),
            on_timeout: Default::default(),
            circuit_breaker: Default::default(),
        }));
        let allowlist = LayerConfig::Allowlist {
            allow: HostSet::default(),
            on_match: Outcome::Allow,
            on_miss: Outcome::Pass,
        };

        let bad = cfg_with(Profile { policy: vec![judge, allowlist], ..Default::default() });
        assert!(
            validate(&bad)
                .iter()
                .any(|d| d.severity == Severity::Warning && d.location == "profiles.p.policy[1]")
        );
    }

    #[test]
    fn unidentified_profile_left_unset_needs_no_check() {
        // `profile: None` means "use the embedded default", which always exists — nothing to
        // validate.
        let mut cfg = cfg_with(Profile::default());
        cfg.identities.unidentified =
            Some(Unidentified { profile: None, action: UnidentifiedAction::default() });
        assert!(!validate(&cfg).iter().any(|d| d.severity == Severity::Error));
    }

    #[test]
    fn unidentified_profile_naming_an_unknown_profile_is_an_error() {
        let mut cfg = cfg_with(Profile::default());
        cfg.identities.unidentified = Some(Unidentified {
            profile: Some("nope".into()),
            action: UnidentifiedAction::default(),
        });
        assert!(
            validate(&cfg).iter().any(|d| d.severity == Severity::Error
                && d.location == "identities.unidentified.profile")
        );

        cfg.identities.unidentified =
            Some(Unidentified { profile: Some("p".into()), action: UnidentifiedAction::default() });
        assert!(!validate(&cfg).iter().any(|d| d.severity == Severity::Error));
    }

    #[test]
    fn a_profile_cannot_both_reference_and_embed_transforms() {
        let mut profile = Profile { transforms: vec!["shared".into()], ..Default::default() };
        profile.request_transforms.headers = Some(Default::default());
        let cfg = cfg_with(profile);
        assert!(
            validate(&cfg)
                .iter()
                .any(|d| d.severity == Severity::Error && d.location == "profiles.p.transforms")
        );
    }

    #[test]
    fn a_profile_transforms_list_can_name_more_than_one_bundle() {
        let mut cfg = Config::default();
        cfg.transforms.insert("a".into(), crate::model::TransformBundle::default());
        cfg.transforms.insert("b".into(), crate::model::TransformBundle::default());
        cfg.profiles.insert(
            "p".into(),
            Profile { transforms: vec!["a".into(), "b".into()], ..Default::default() },
        );
        assert!(!validate(&cfg).iter().any(|d| d.severity == Severity::Error));
    }

    #[test]
    fn an_unknown_bundle_anywhere_in_the_transforms_list_is_reported() {
        let mut cfg = Config::default();
        cfg.transforms.insert("a".into(), crate::model::TransformBundle::default());
        cfg.profiles.insert(
            "p".into(),
            Profile { transforms: vec!["a".into(), "nope".into()], ..Default::default() },
        );
        let diagnostics = validate(&cfg);
        assert!(diagnostics.iter().any(|d| d.severity == Severity::Error
            && d.location == "profiles.p.transforms"
            && d.message.contains("nope")));
    }

    #[test]
    fn two_bundles_both_setting_a_headers_allowlist_on_the_same_side_is_rejected() {
        let mut cfg = Config::default();
        let mut with_headers = crate::model::TransformBundle::default();
        with_headers.request_transforms.headers =
            Some(crate::model::HeaderFilterSpec { allow: vec!["accept".into()], deny: vec![] });
        cfg.transforms.insert("a".into(), with_headers.clone());
        cfg.transforms.insert("b".into(), with_headers);
        cfg.profiles.insert(
            "p".into(),
            Profile { transforms: vec!["a".into(), "b".into()], ..Default::default() },
        );
        let diagnostics = validate(&cfg);
        assert!(diagnostics.iter().any(|d| d.severity == Severity::Error
            && d.location == "profiles.p.transforms"
            && d.message.contains('a')
            && d.message.contains('b')));
    }

    #[test]
    fn one_bundle_setting_request_headers_and_another_setting_response_headers_is_fine() {
        let mut cfg = Config::default();
        let mut req_only = crate::model::TransformBundle::default();
        req_only.request_transforms.headers =
            Some(crate::model::HeaderFilterSpec { allow: vec!["accept".into()], deny: vec![] });
        let mut resp_only = crate::model::TransformBundle::default();
        resp_only.response_transforms.headers = Some(crate::model::HeaderFilterSpec {
            allow: vec!["content-type".into()],
            deny: vec![],
        });
        cfg.transforms.insert("a".into(), req_only);
        cfg.transforms.insert("b".into(), resp_only);
        cfg.profiles.insert(
            "p".into(),
            Profile { transforms: vec!["a".into(), "b".into()], ..Default::default() },
        );
        assert!(!validate(&cfg).iter().any(|d| d.severity == Severity::Error));
    }

    #[test]
    fn invalid_request_header_names_and_values_report_their_config_paths() {
        let mut profile = Profile::default();
        profile.request_transforms.set_headers.insert("bad header".into(), "value".into());
        profile.request_transforms.set_headers.insert("x-good-name".into(), "line\nbreak".into());
        profile.request_transforms.set_headers.insert("Content-Length".into(), "99".into());

        let diagnostics = validate(&cfg_with(profile));
        assert!(diagnostics.iter().any(|d| {
            d.severity == Severity::Error
                && d.location == "profiles.p.request_transforms.set_headers.bad header"
                && d.message.contains("invalid header name")
        }));
        assert!(diagnostics.iter().any(|d| {
            d.severity == Severity::Error
                && d.location == "profiles.p.request_transforms.set_headers.x-good-name"
                && d.message.contains("invalid header value")
        }));
        assert!(diagnostics.iter().any(|d| {
            d.severity == Severity::Error
                && d.location == "profiles.p.request_transforms.set_headers.Content-Length"
                && d.message.contains("managed by the proxy")
        }));
    }

    #[test]
    fn llm_router_rejects_ambiguous_endpoints_and_non_origin_config_values() {
        let profile: Profile = crate::from_yaml(
            r#"
default_action: deny
request_transforms:
  llm_router:
    listen:
      - { dialect: openai, hosts: ["https://api.example.com"], paths: ["chat"] }
      - { dialect: anthropic, hosts: ["API.EXAMPLE.COM"], paths: ["/v1/chat/completions"] }
      - { dialect: openai, hosts: ["api.example.com"], paths: ["/v1/chat/completions"] }
    models:
      alias:
        model: origin-model
        dialect: anthropic
        host: "origin.example.com/path"
        path: "v1/messages"
        port: 443
"#,
        )
        .unwrap();

        let diagnostics = validate(&cfg_with(profile));
        for location in [
            "profiles.p.request_transforms.llm_router.listen[0].hosts[0]",
            "profiles.p.request_transforms.llm_router.listen[0].paths[0]",
            "profiles.p.request_transforms.llm_router.listen[2]",
            "profiles.p.request_transforms.llm_router.models.alias.host",
            "profiles.p.request_transforms.llm_router.models.alias.path",
        ] {
            assert!(
                diagnostics.iter().any(|d| d.severity == Severity::Error && d.location == location),
                "missing diagnostic for {location}: {diagnostics:#?}"
            );
        }
    }

    #[test]
    fn a_complete_cross_dialect_llm_router_is_valid() {
        let profile: Profile = crate::from_yaml(
            r#"
default_action: deny
request_transforms:
  llm_router:
    listen:
      - { dialect: openai, hosts: ["api.openai.com"] }
      - { dialect: anthropic, hosts: ["api.anthropic.com"] }
    models:
      fast: { model: "gpt-5-mini", dialect: openai, host: "api.openai.com" }
      smart: { model: "claude-sonnet-4-5", dialect: anthropic, host: "api.anthropic.com" }
"#,
        )
        .unwrap();

        assert!(
            !validate(&cfg_with(profile)).iter().any(|d| d.severity == Severity::Error),
            "valid router config was rejected"
        );
    }

    #[test]
    fn a_header_filter_setting_both_allow_and_deny_is_rejected() {
        let mut profile = Profile::default();
        profile.request_transforms.headers = Some(crate::model::HeaderFilterSpec {
            allow: vec!["accept".into()],
            deny: vec!["x-custom".into()],
        });
        let diagnostics = validate(&cfg_with(profile));
        assert!(diagnostics.iter().any(|d| d.severity == Severity::Error
            && d.location == "profiles.p.request_transforms.headers"
            && d.message.contains("both")));
    }

    #[test]
    fn a_header_filter_setting_neither_allow_nor_deny_is_rejected() {
        let mut profile = Profile::default();
        profile.response_transforms.headers = Some(crate::model::HeaderFilterSpec::default());
        let diagnostics = validate(&cfg_with(profile));
        assert!(diagnostics.iter().any(|d| d.severity == Severity::Error
            && d.location == "profiles.p.response_transforms.headers"
            && d.message.contains("does nothing")));
    }

    #[test]
    fn a_header_filter_setting_only_deny_is_fine() {
        let mut profile = Profile::default();
        profile.request_transforms.headers =
            Some(crate::model::HeaderFilterSpec { allow: vec![], deny: vec!["x-custom".into()] });
        assert!(!validate(&cfg_with(profile)).iter().any(|d| d.severity == Severity::Error));
    }

    #[test]
    fn response_limit_replacement_must_fit_its_declared_budget() {
        let profile: Profile = crate::from_yaml(
            r#"
default_action: deny
response_transforms:
  body:
    - transform: limit
      max_bytes: 4
      on_oversize:
        action: replace
        body: "too long"
"#,
        )
        .unwrap();

        let diagnostics = validate(&cfg_with(profile));
        assert!(diagnostics.iter().any(|d| {
            d.severity == Severity::Error
                && d.location == "profiles.p.response_transforms.body[0].on_oversize.body"
                && d.message.contains("8 bytes")
                && d.message.contains("max_bytes is 4")
        }));
    }

    #[test]
    fn a_profile_referencing_an_unknown_transform_bundle_is_an_error() {
        let cfg = cfg_with(Profile { transforms: vec!["nope".into()], ..Default::default() });
        assert!(
            validate(&cfg)
                .iter()
                .any(|d| d.severity == Severity::Error && d.location == "profiles.p.transforms")
        );
    }

    #[test]
    fn a_profile_referencing_an_unknown_bind_group_is_an_error() {
        let cfg = cfg_with(Profile {
            sandbox: crate::model::Sandbox {
                bind_groups: vec!["nope".into()],
                ..Default::default()
            },
            ..Default::default()
        });
        let diagnostics = validate(&cfg);
        assert!(diagnostics.iter().any(|d| {
            d.severity == Severity::Error
                && d.location == "profiles.p.sandbox.bind_groups"
                && d.message.contains("nope")
        }));
    }
}
