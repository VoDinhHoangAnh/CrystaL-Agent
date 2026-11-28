use regex::Regex;
use std::sync::OnceLock;

fn patterns() -> &'static Vec<Regex> {
    static PATTERNS: OnceLock<Vec<Regex>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        [
            r"(?s)-----BEGIN (?:[A-Z ]*PRIVATE KEY)-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)",
            r#"(?i)\b[a-z][a-z0-9+.-]*://[^\s/@:]*:[^\s/@]+@"#,
            r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b|\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b",
        ].into_iter().map(|p| Regex::new(p).expect("constant privacy regex")).collect()
    })
}

pub fn redact(input: &str) -> (String, bool) {
    let mut safe = input.to_owned();
    let mut found = false;
    for pattern in patterns() {
        found |= pattern.is_match(&safe);
        safe = pattern.replace_all(&safe, "[REDACTED]").into_owned();
    }
    // Lex identifiers separately from separators and values. Whitespace alone is
    // meaningful only for a CLI parameter or an explicit authorization scheme;
    // ordinary words/usernames must never consume the next parameter's name.
    let mut output = String::new();
    let mut copied = 0;
    for matched in identifiers().find_iter(&safe) {
        let key = matched.as_str();
        if matched.start() < copied || !is_secret_key(key) {
            continue;
        }
        let Some(start) = parameter_value_start(&safe, &matched) else {
            continue;
        };
        let value = &safe[start..];
        if value.is_empty() {
            continue;
        }
        let end = parameter_value_end(&safe, start, key);
        output.push_str(&safe[copied..matched.start()]);
        output.push_str("[REDACTED]");
        copied = end;
        found = true;
    }
    output.push_str(&safe[copied..]);
    (output, found)
}

fn identifiers() -> &'static Regex {
    static IDENTIFIER: OnceLock<Regex> = OnceLock::new();
    IDENTIFIER.get_or_init(|| {
        Regex::new(r"(?i)(?:--?|/)?[a-z0-9_][a-z0-9_.-]*").expect("constant identifier regex")
    })
}

fn parameter_value_start(input: &str, matched: &regex::Match<'_>) -> Option<usize> {
    let key = matched.as_str();
    let tail = &input[matched.end()..];
    let tail = tail.strip_prefix(['"', '\'']).unwrap_or(tail);
    let rest = tail.trim_start();
    let assigned = rest.starts_with([':', '=']);
    let flag = key.starts_with(['-', '/'])
        && (matched.start() == 0
            || input[..matched.start()]
                .ends_with(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | ';' | '(')));
    let scheme = key.eq_ignore_ascii_case("bearer")
        && (matched.start() == 0
            || input[..matched.start()].ends_with(|c: char| {
                c.is_whitespace()
                    || matches!(
                        c,
                        '\'' | '"' | ':' | ';' | ',' | '(' | '[' | '{' | '=' | '|' | '&'
                    )
            }));
    let header = canonical_key(key).ends_with("authorization")
        && rest
            .split_whitespace()
            .next()
            .is_some_and(|s| s.eq_ignore_ascii_case("bearer") || s.eq_ignore_ascii_case("basic"));
    if !assigned && !(tail.starts_with(char::is_whitespace) && (flag || scheme || header)) {
        return None;
    }
    let value = if assigned {
        rest[1..].trim_start()
    } else {
        rest
    };
    // Ambiguous/missing values do not stop scanning subsequent parameters.
    let start = input.len() - value.len();
    if !assigned {
        let next_flag = if scheme {
            value.starts_with("--")
        } else {
            value.starts_with(['-', '/'])
        };
        if next_flag {
            return None;
        }
        // A preceding valueless flag must not absorb a marker produced for the
        // next argument on an earlier pass. Only standalone markers are exempt.
        if value.starts_with('[')
            && matches!(
                &value[..value_end(value, quote_at(&input[..start]))],
                "[REDACTED]" | "[OMITTED]"
            )
        {
            return None;
        }
    }
    Some(start)
}

fn parameter_value_end(input: &str, start: usize, key: &str) -> usize {
    let outer_quote = quote_at(&input[..start]);
    let mut end = start + value_end(&input[start..], outer_quote);
    if canonical_key(key).ends_with("authorization")
        && (input[start..end].eq_ignore_ascii_case("bearer")
            || input[start..end].eq_ignore_ascii_case("basic"))
    {
        // After an explicit Authorization scheme, '-' and '/' begin credentials,
        // not CLI flags. Do not cross a closing header quote to find a credential.
        if input[end..].starts_with(char::is_whitespace) {
            let credential = input[end..].trim_start();
            let length = value_end(credential, outer_quote);
            if length > 0 {
                end = input.len() - credential.len() + length;
            }
        }
    }
    end
}

// Before extracting an embedded document, protect any enclosing secret token or
// parameter as a whole. Splitting a quoted value/URL/argument at a bracket would
// discard the label and could expose its suffix on the next sanitization pass.
pub(crate) fn secret_span_containing(input: &str, offset: usize) -> Option<std::ops::Range<usize>> {
    for pattern in patterns() {
        if let Some(matched) = pattern
            .find_iter(input)
            .find(|m| m.start() < offset && m.end() > offset)
        {
            return Some(matched.range());
        }
    }
    identifiers()
        .find_iter(input)
        .take_while(|m| m.start() < offset)
        .find_map(|matched| {
            if !is_secret_key(matched.as_str()) {
                return None;
            }
            let start = parameter_value_start(input, &matched)?;
            let end = parameter_value_end(input, start, matched.as_str());
            (start <= offset && end > offset).then_some(matched.start()..end)
        })
}

// Bounded argument lexer, not a shell evaluator. Quotes and backslash/backtick
// escapes are honored in both assigned and space-delimited values. Unterminated
// quoted values consume the remainder, never exposing a credential suffix.
fn quote_at(prefix: &str) -> Option<char> {
    let mut quote = None;
    let mut quote_start = 0;
    let mut escaped = false;
    for (offset, ch) in prefix.char_indices() {
        if escaped {
            escaped = false;
            // Windows directory arguments can end in a literal backslash.
            // At their token boundary, the following quote closes the path.
            let path = &prefix[quote_start..offset];
            let windows_path = path.starts_with("\\\\")
                || (path.starts_with(|c: char| c.is_ascii_alphabetic())
                    && path.get(1..3) == Some(":\\"));
            if ch == '"'
                && quote == Some('"')
                && path.ends_with('\\')
                && windows_path
                && (prefix[offset + 1..].is_empty()
                    || prefix[offset + 1..].starts_with(char::is_whitespace))
            {
                quote = None;
            }
        } else if matches!(ch, '\\' | '`') {
            escaped = true;
        } else if quote == Some(ch) {
            quote = None;
        } else if quote.is_none()
            && matches!(ch, '"' | '\'')
            // Apostrophes inside prose words are not enclosing header quotes.
            && !(ch == '\'' && prefix[..offset].ends_with(char::is_alphanumeric))
        {
            quote = Some(ch);
            quote_start = offset + ch.len_utf8();
        }
    }
    quote
}

fn value_end(value: &str, outer_quote: Option<char>) -> usize {
    let mut quote = None;
    let mut escaped = false;
    let mut brackets = 0usize;
    for (offset, ch) in value.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if matches!(ch, '\\' | '`') {
            escaped = true;
            continue;
        }
        if let Some(active) = quote {
            if ch == active {
                quote = None;
            }
        } else if offset > 0 && brackets == 0 && outer_quote == Some(ch) {
            // Initial quotes and quotes inside bracketed values belong to the
            // credential, even within cmd quotes or unmatched surrounding quotes.
            return offset;
        } else if matches!(ch, '"' | '\'') {
            quote = Some(ch);
        } else if matches!(ch, '[' | '{') {
            brackets += 1;
        } else if matches!(ch, ']' | '}') {
            brackets = brackets.saturating_sub(1);
        } else if ch.is_whitespace() && brackets == 0 {
            return offset;
        }
    }
    value.len()
}

pub fn contains_secret(input: &str) -> bool {
    redact(input).1
}

pub(crate) fn canonical_key(key: &str) -> String {
    key.rsplit(':')
        .next()
        .unwrap_or(key)
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .flat_map(char::to_lowercase)
        .collect()
}

pub fn is_command_line_key(key: &str) -> bool {
    let key = canonical_key(key);
    key.contains("commandline") || key.contains("cmdline") || key == "processcommand"
}

pub(crate) fn is_secret_key(key: &str) -> bool {
    let key = canonical_key(key);
    // All recognized families accept prefixes in every carrier. The policy is
    // deliberately suffix based; words merely containing a family stay safe.
    [
        "password",
        "passwd",
        "pwd",
        "token",
        "apikey",
        "authorization",
        "bearer",
        "secret",
        "credential",
        "credentials",
        "privatekey",
        "connectionstring",
        "cookie",
        "signature",
        "sig",
        "sharedaccesskey",
        "accountkey",
        "awsaccesskeyid",
        "secretkey",
        "secretaccesskey",
    ]
    .iter()
    .any(|suffix| key.ends_with(suffix))
}
