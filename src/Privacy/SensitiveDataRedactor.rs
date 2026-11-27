use regex::Regex;
use std::sync::OnceLock;

fn patterns() -> &'static Vec<Regex> {
    static PATTERNS: OnceLock<Vec<Regex>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        [
            r"(?s)-----BEGIN (?:[A-Z ]*PRIVATE KEY)-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)",
            r#"(?i)\b(?:authorization|proxy-authorization)\s*[:=]?\s*(?:"(?:\\.|[^"\\])*(?:"|$)|'(?:\\.|[^'\\])*(?:'|$)|(?:bearer|basic)\s+(?:"(?:\\.|[^"\\])*(?:"|$)|'(?:\\.|[^'\\])*(?:'|$)|[^\s"']+))"#,
            r#"(?i)\bbearer\s+(?:"(?:\\.|[^"\\])*(?:"|$)|'(?:\\.|[^'\\])*(?:'|$)|[^\s"']+)"#,
            r#"(?i)\b(?:password|passwd|pwd|(?:access[_-]?|refresh[_-]?|id[_-]?|session[_-]?)?token|api[_-]?key|client[_-]?secret|authorization|secret|credential|connection[_-]?string|sharedaccesskey|accountkey|signature|sig|cookie|set-cookie)\b["']?\s*(?:[:=]\s*|\s+)(?:"(?:\\.|[^"\\])*(?:"|$)|'(?:\\.|[^'\\])*(?:'|$)|[^\s"']+)"#,
            r#"(?i)\b[a-z][a-z0-9+.-]*://[^\s/@:]+:[^\s/@]+@"#,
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
    (safe, found)
}

pub fn contains_secret(input: &str) -> bool {
    patterns().iter().any(|p| p.is_match(input))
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
    ) || key.ends_with("password")
        || key.ends_with("secret")
}
