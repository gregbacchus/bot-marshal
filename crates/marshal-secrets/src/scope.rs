//! Where a swap applies: hosts, optionally narrowed to paths.
//!
//! A path scope decides which credential a request carries, so it is judged against what the
//! *upstream* might make of the path, not only what was written. The proxy forwards the path
//! byte for byte; servers differ in how often they percent-decode it, whether `\` separates
//! segments, and whether they resolve `..` before or after. Rather than guess, a path that
//! any of those readings could move out of its prefix matches no path-scoped rule at all, and
//! the request goes on without that credential.

use marshal_policy::HostMatcher;

/// One entry of a swap's `rules`: a set of hosts and, optionally, the paths on them.
#[derive(Debug, Clone)]
pub struct ScopeRule {
    hosts: HostMatcher,
    /// `None` is the whole host. Never `Some` and empty: config rejects `paths: []`.
    paths: Option<Vec<PathPattern>>,
}

impl ScopeRule {
    pub fn new(hosts: HostMatcher, paths: Option<Vec<PathPattern>>) -> Self {
        Self { hosts, paths }
    }
}

/// The outcome of testing a request against a swap's rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScopeMatch {
    Matched,
    Unmatched,
    /// The host matched a path-scoped rule, but the path could be read more than one way.
    AmbiguousPath,
}

/// Each rule is tested as a whole, so one rule's paths never apply to another rule's host.
pub(crate) fn match_rules(rules: &[ScopeRule], host: &str, path: &str) -> ScopeMatch {
    let mut outcome = ScopeMatch::Unmatched;
    for rule in rules {
        if rule.hosts.matches(host).is_none() {
            continue;
        }
        let Some(patterns) = &rule.paths else { return ScopeMatch::Matched };
        if is_ambiguous(path) {
            outcome = ScopeMatch::AmbiguousPath;
        } else if patterns.iter().any(|p| p.matches(path)) {
            return ScopeMatch::Matched;
        }
    }
    outcome
}

#[derive(Debug, thiserror::Error)]
#[error("invalid path pattern {pattern:?}: {reason}")]
pub struct PathPatternError {
    pattern: String,
    reason: &'static str,
}

/// An exact path, or a prefix written with a trailing `/*`.
///
/// Deliberately not a general glob, for the reason [`HostMatcher`] is not one: the only
/// wildcard is a whole trailing segment, so `/repos/acme/*` can never reach
/// `/repos/acme-evil`.
#[derive(Debug, Clone)]
pub struct PathPattern {
    /// The pattern split on `/`, without the trailing `*`.
    segments: Vec<String>,
    prefix: bool,
}

impl PathPattern {
    pub fn parse(pattern: &str) -> Result<Self, PathPatternError> {
        let err = |reason| PathPatternError { pattern: pattern.to_owned(), reason };

        if !pattern.starts_with('/') {
            return Err(err("must start with `/`"));
        }
        let (literal, prefix) = match pattern.strip_suffix("/*") {
            Some(rest) => (rest, true),
            None => (pattern, false),
        };
        if literal.contains('*') {
            return Err(err("`*` is only supported as a whole trailing segment, `/*`"));
        }
        if literal.contains(['?', '#']) {
            return Err(err("matches the path only; a query or fragment can never match"));
        }
        if literal.contains('%') {
            return Err(err("write the decoded characters, not percent escapes"));
        }
        if literal.contains(['\\', ';']) || literal.chars().any(char::is_control) {
            return Err(err("`\\`, `;` and control characters are not supported"));
        }
        let segments: Vec<String> = literal.split('/').map(str::to_owned).collect();
        if segments.iter().any(|s| s == "." || s == "..") {
            return Err(err("`.` and `..` segments can never match"));
        }
        Ok(Self { segments, prefix })
    }

    /// Callers must have rejected [`is_ambiguous`] paths first.
    ///
    /// The raw path is split *before* each segment is decoded, so an encoded `/` cannot
    /// manufacture a segment boundary: `/repos/acme%2Fx` is not under `/repos/acme/`.
    /// Matching is case-sensitive, which errs towards not injecting.
    fn matches(&self, path: &str) -> bool {
        let mut actual = path.split('/');
        let all_literals_match = self.segments.iter().all(|expected| {
            actual.next().is_some_and(|raw| percent_decode(raw.as_bytes()) == expected.as_bytes())
        });
        // A prefix needs at least one further segment (possibly empty, as in `/acme/`); an
        // exact pattern needs none.
        all_literals_match && actual.next().is_some() == self.prefix
    }
}

/// Each decoding round can shorten a path by as little as two bytes (`%2525…`), and the client
/// chooses the path, so decoding to a fixed point would be quadratic work on the request path.
/// No real client nests escapes this deeply.
const MAX_DECODE_ROUNDS: usize = 8;

/// Whether some server could resolve `path` to somewhere other than what it spells.
///
/// Decodes until nothing changes (giving up, as ambiguous, past [`MAX_DECODE_ROUNDS`]), so double encoding (`%252e%252e`) is seen through, then
/// looks for dot segments with both `/` and `\` as separators. A segment is cut at `;` (path
/// parameters, which some servers drop before resolving `..`), `?` and `#` first.
fn is_ambiguous(path: &str) -> bool {
    if has_malformed_escape(path.as_bytes()) {
        return true;
    }
    let mut decoded = path.as_bytes().to_vec();
    let mut rounds = 0;
    loop {
        let next = percent_decode(&decoded);
        if next == decoded {
            break;
        }
        if rounds == MAX_DECODE_ROUNDS {
            return true;
        }
        rounds += 1;
        decoded = next;
    }
    // Non-UTF-8 covers the overlong forms (`%c0%ae`) a lax decoder reads as `.` or `/`.
    let Ok(decoded) = String::from_utf8(decoded) else { return true };
    decoded.contains('\0')
        || decoded.split(['/', '\\']).any(|segment| {
            let name = segment.split([';', '?', '#']).next().unwrap_or_default();
            name == "." || name == ".."
        })
}

fn has_malformed_escape(bytes: &[u8]) -> bool {
    bytes.iter().enumerate().any(|(i, b)| {
        *b == b'%'
            && !bytes.get(i + 1..i + 3).is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
    })
}

/// One round of decoding; anything that is not a complete escape passes through.
pub(crate) fn percent_decode(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((h << 4) | l);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(host: &str, paths: &[&str]) -> ScopeRule {
        let hosts = HostMatcher::new([host], Vec::<&str>::new()).unwrap();
        let paths = paths.iter().map(|p| PathPattern::parse(p).unwrap()).collect::<Vec<_>>();
        ScopeRule::new(hosts, (!paths.is_empty()).then_some(paths))
    }

    fn check(pattern: &str, path: &str) -> ScopeMatch {
        match_rules(&[rule("h.test", &[pattern])], "h.test", path)
    }

    #[test]
    fn a_trailing_star_matches_everything_below_and_nothing_beside() {
        for path in ["/repos/acme/x", "/repos/acme/x/pulls/1", "/repos/acme/", "/repos/%61cme/x"] {
            assert_eq!(check("/repos/acme/*", path), ScopeMatch::Matched, "{path}");
        }
        for path in [
            "/repos/acme",
            "/repos/acme-evil/x",
            "/repos/Acme/x",
            "/repos/acme%2Fx",
            "/repos%2Facme/x",
            "//repos/acme/x",
            "/other/repos/acme/x",
            "/",
            "*",
        ] {
            assert_eq!(check("/repos/acme/*", path), ScopeMatch::Unmatched, "{path}");
        }
    }

    #[test]
    fn a_pattern_without_a_star_is_exact() {
        assert_eq!(check("/graphql", "/graphql"), ScopeMatch::Matched);
        assert_eq!(check("/graphql", "/graphql/"), ScopeMatch::Unmatched);
        assert_eq!(check("/graphql", "/graphql/x"), ScopeMatch::Unmatched);
        assert_eq!(check("/*", "/anything/at/all"), ScopeMatch::Matched);
    }

    #[test]
    fn an_encoded_slash_below_the_prefix_is_ordinary_data() {
        assert_eq!(
            check("/repos/acme/*", "/repos/acme/x/branches/feature%2Fy"),
            ScopeMatch::Matched
        );
    }

    #[test]
    fn a_path_that_could_resolve_elsewhere_matches_no_path_scoped_rule() {
        for path in [
            "/repos/acme/../other/x",
            "/repos/acme/./x",
            "/repos/acme/x/..",
            "/repos/acme/%2e%2e/other",
            "/repos/acme/.%2E/other",
            "/repos/acme/x/%2e%2e",
            "/repos/acme/..%2fother",
            "/repos/acme/x%2F..%2F..%2Fother",
            "/repos/acme/..%5cother",
            "/repos/acme/..\\other",
            "/repos/acme/%252e%252e/other",
            "/repos/acme/%25252e%25252e/other",
            "/repos/acme/..;/other",
            "/repos/acme/..%3f/other",
            "/repos/acme/%c0%ae%c0%ae/other",
            "/repos/acme/x%00",
            "/repos/acme/%zz",
            "/repos/acme/%2",
        ] {
            assert_eq!(check("/repos/acme/*", path), ScopeMatch::AmbiguousPath, "{path}");
        }
    }

    #[test]
    fn escapes_nested_past_the_cap_are_ambiguous() {
        let path = format!("/repos/acme/%{}41", "25".repeat(30_000));
        assert_eq!(check("/repos/acme/*", &path), ScopeMatch::AmbiguousPath);
    }

    #[test]
    fn dots_that_are_part_of_a_name_are_not_traversal() {
        for path in ["/repos/acme/.github", "/repos/acme/x/compare/a...b", "/repos/acme/x..y"] {
            assert_eq!(check("/repos/acme/*", path), ScopeMatch::Matched, "{path}");
        }
    }

    #[test]
    fn a_rules_paths_apply_only_to_its_own_host() {
        let rules = [rule("a.test", &["/a/*"]), rule("b.test", &["/b/*"])];
        assert_eq!(match_rules(&rules, "a.test", "/a/x"), ScopeMatch::Matched);
        assert_eq!(match_rules(&rules, "b.test", "/b/x"), ScopeMatch::Matched);
        assert_eq!(match_rules(&rules, "a.test", "/b/x"), ScopeMatch::Unmatched);
        assert_eq!(match_rules(&rules, "b.test", "/a/x"), ScopeMatch::Unmatched);
    }

    #[test]
    fn a_rule_without_paths_still_covers_the_whole_host() {
        let rules = [rule("h.test", &["/a/*"]), rule("h.test", &[])];
        assert_eq!(match_rules(&rules, "h.test", "/b/../c"), ScopeMatch::Matched);
    }

    #[test]
    fn patterns_that_could_not_mean_what_they_say_are_rejected() {
        for pattern in [
            "",
            "repos/acme/*",
            "/repos/acme*",
            "/repos/*/x",
            "/repos/**",
            "/repos/acme/../*",
            "/repos/%61cme",
            "/repos?x=1",
            "/repos#x",
            "/a\\b",
            "/a;b",
        ] {
            assert!(PathPattern::parse(pattern).is_err(), "{pattern:?} should be rejected");
        }
    }
}
