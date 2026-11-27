use regex::Regex;
use std::sync::OnceLock;

fn patterns() -> &'static Vec<Regex> {
    static PATTERNS: OnceLock<Vec<Regex>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        [
            r"(?s)-----BEGIN (?:[A-Z ]*PRIVATE KEY)-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)",
            r#"(?i)\b(?:authorization|proxy-authorization)\s*[:=]?\s*(?:"(?:\\.|[^"\\])*(?:"|$)|'(?:\\.|[^'\\])*(?:'|$)|(?:bearer|basic)\s+(?:"(?:\\.|[^"\\])*(?:"|$)|'(?:\\.|[^'\\])*(?:'|$)|[^\s"']+))"#,
            r#"(?i)\bbearer\s+(?:"(?:\\.|[^"\\])*(?:"|$)|'(?:\\.|[^'\\])*(?:'|$)|[^\s"']+)"#,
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
    // Discover identifiers, then use the same classification as JSON and XML.
    // A non-secret candidate never consumes its value, which may contain an assignment.
    static ASSIGNMENT: OnceLock<Regex> = OnceLock::new();
    let assignment = ASSIGNMENT.get_or_init(|| {
        Regex::new(r#"(?i)\b([a-z][a-z0-9_.-]*)["']?(?:\s*[:=]\s*|\s+)"#)
            .expect("constant assignment regex")
    });
    let mut output = String::new();
    let mut copied = 0;
    for capture in assignment.captures_iter(&safe) {
        let matched = capture.get(0).expect("assignment match");
        if matched.start() < copied || !is_secret_key(&capture[1]) {
            continue;
        }
        let tail = &safe[matched.end()..];
        let mut end = matched.end();
        if let Some(quote @ ('"' | '\'')) = tail.chars().next() {
            let mut escaped = false;
            for (offset, ch) in tail.char_indices().skip(1) {
                end = matched.end() + offset + ch.len_utf8();
                if !escaped && ch == quote {
                    break;
                }
                escaped = !escaped && ch == '\\';
            }
            end = end.max(matched.end() + 1);
        } else {
            end += tail
                .find(|ch: char| ch.is_whitespace() || ch == '"' || ch == '\'')
                .unwrap_or(tail.len());
        }
        if end == matched.end() {
            continue;
        }
        output.push_str(&safe[copied..matched.start()]);
        output.push_str("[REDACTED]");
        copied = end;
        found = true;
    }
    output.push_str(&safe[copied..]);
    (output, found)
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
    matches!(
        key.as_str(),
        "password"
            | "passwd"
            | "pwd"
            | "token"
            | "accesstoken"
            | "refreshtoken"
            | "idtoken"
            | "sessiontoken"
            | "apikey"
            | "clientsecret"
            | "authorization"
            | "proxyauthorization"
            | "bearer"
            | "secret"
            | "credential"
            | "credentials"
            | "privatekey"
            | "connectionstring"
            | "cookie"
            | "setcookie"
            | "signature"
            | "sig"
            | "sharedaccesskey"
            | "accountkey"
            | "awssecretaccesskey"
            | "awsaccesskeyid"
            | "awssessiontoken"
    ) || [
        "password",
        "passwd",
        "pwd",
        "secret",
        "secretkey",
        "secretaccesskey",
        "token",
        "apikey",
        "privatekey",
        "connectionstring",
        "credential",
        "credentials",
    ]
    .iter()
    .any(|suffix| key.ends_with(suffix))
}
