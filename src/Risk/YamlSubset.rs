use serde_json::{Map, Number, Value};

#[derive(Clone, Debug)]
struct Line<'a> {
    number: usize,
    indent: usize,
    content: &'a str,
}

/// Parses a strict, indentation-based YAML subset into `serde_json::Value`.
/// Supports nested mappings, block/inline sequences, comments outside quotes,
/// single-quoted raw strings (ideal for Windows paths), and double-quoted strings.
pub fn parse_yaml(input: &str) -> Result<Value, String> {
    let lines = preprocess_lines(input)?;
    if lines.is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    let mut index = 0usize;
    let base_indent = lines[0].indent;
    let value = parse_block(&lines, &mut index, base_indent)?;
    if index < lines.len() {
        return Err(format!(
            "yaml line {}: unexpected trailing content",
            lines[index].number
        ));
    }
    Ok(value)
}

fn preprocess_lines(input: &str) -> Result<Vec<Line<'_>>, String> {
    let mut out = Vec::new();
    for (idx, raw) in input.lines().enumerate() {
        let number = idx + 1;
        let without_cr = raw.strip_suffix('\r').unwrap_or(raw);
        let stripped = strip_comment(without_cr, number)?;
        let trimmed_end = stripped.trim_end_matches([' ', '\t']);
        if trimmed_end.trim().is_empty() {
            continue;
        }
        let indent_bytes = trimmed_end
            .bytes()
            .take_while(|b| *b == b' ' || *b == b'\t')
            .count();
        if trimmed_end[..indent_bytes].contains('\t') {
            return Err(format!(
                "yaml line {number}: tabs are not allowed for indentation"
            ));
        }
        let content = &trimmed_end[indent_bytes..];
        if content == "---" || content == "..." {
            continue;
        }
        out.push(Line {
            number,
            indent: indent_bytes,
            content,
        });
    }
    Ok(out)
}

fn strip_comment(line: &str, line_number: usize) -> Result<&str, String> {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else {
            match b {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                b'#' => {
                    if i == 0 || bytes[i - 1].is_ascii_whitespace() {
                        return Ok(&line[..i]);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    if in_single || in_double {
        return Err(format!(
            "yaml line {line_number}: unterminated quoted string"
        ));
    }
    Ok(line)
}

fn parse_block(lines: &[Line<'_>], index: &mut usize, indent: usize) -> Result<Value, String> {
    let line = &lines[*index];
    if is_sequence_line(line.content) {
        parse_sequence(lines, index, indent)
    } else {
        parse_mapping(lines, index, indent)
    }
}

fn is_sequence_line(content: &str) -> bool {
    content == "-" || content.starts_with("- ")
}

fn parse_sequence(lines: &[Line<'_>], index: &mut usize, indent: usize) -> Result<Value, String> {
    let mut items = Vec::new();
    while *index < lines.len() {
        let line = &lines[*index];
        if line.indent < indent {
            break;
        }
        if line.indent > indent {
            return Err(format!(
                "yaml line {}: unexpected indentation in sequence",
                line.number
            ));
        }
        if !is_sequence_line(line.content) {
            break;
        }
        let line_number = line.number;
        let rest = line.content.strip_prefix('-').unwrap_or("").trim_start();
        *index += 1;

        if rest.is_empty() {
            if *index < lines.len() && lines[*index].indent > indent {
                let child_indent = lines[*index].indent;
                items.push(parse_block(lines, index, child_indent)?);
            } else {
                items.push(Value::Null);
            }
            continue;
        }

        // Handle inline map entry starting on the same line as `- key: value`
        if let Some((key, val_part)) = split_key_value(rest, line_number)? {
            let mut map = Map::new();
            let item_indent = indent + 2;
            let val_trimmed = val_part.trim();
            let first_val = if val_trimmed.is_empty() {
                if *index < lines.len() && lines[*index].indent > item_indent {
                    let child_indent = lines[*index].indent;
                    parse_block(lines, index, child_indent)?
                } else {
                    Value::Null
                }
            } else {
                parse_inline_value(val_trimmed, line_number)?
            };
            map.insert(key, first_val);

            while *index < lines.len() {
                let next = &lines[*index];
                if next.indent < item_indent {
                    break;
                }
                if next.indent == indent && is_sequence_line(next.content) {
                    break;
                }
                if next.indent != item_indent {
                    return Err(format!(
                        "yaml line {}: unexpected indentation in sequence item mapping",
                        next.number
                    ));
                }
                insert_mapping_entry(&mut map, lines, index, item_indent)?;
            }
            items.push(Value::Object(map));
        } else {
            items.push(parse_inline_value(rest, line_number)?);
        }
    }
    Ok(Value::Array(items))
}

fn parse_mapping(lines: &[Line<'_>], index: &mut usize, indent: usize) -> Result<Value, String> {
    let mut map = Map::new();
    while *index < lines.len() {
        let line = &lines[*index];
        if line.indent < indent {
            break;
        }
        if line.indent > indent {
            return Err(format!(
                "yaml line {}: unexpected indentation in mapping",
                line.number
            ));
        }
        if is_sequence_line(line.content) {
            break;
        }
        insert_mapping_entry(&mut map, lines, index, indent)?;
    }
    Ok(Value::Object(map))
}

fn insert_mapping_entry(
    map: &mut Map<String, Value>,
    lines: &[Line<'_>],
    index: &mut usize,
    indent: usize,
) -> Result<(), String> {
    let line = &lines[*index];
    let line_number = line.number;
    let Some((key, val_part)) = split_key_value(line.content, line_number)? else {
        return Err(format!("yaml line {line_number}: expected 'key: value'"));
    };
    *index += 1;
    let val_trimmed = val_part.trim();
    let value = if val_trimmed.is_empty() {
        if *index < lines.len() && lines[*index].indent > indent {
            let child_indent = lines[*index].indent;
            parse_block(lines, index, child_indent)?
        } else if *index < lines.len()
            && lines[*index].indent == indent
            && is_sequence_line(lines[*index].content)
        {
            parse_sequence(lines, index, indent)?
        } else {
            Value::Null
        }
    } else {
        parse_inline_value(val_trimmed, line_number)?
    };
    if map.insert(key.clone(), value).is_some() {
        return Err(format!("yaml line {line_number}: duplicate key '{key}'"));
    }
    Ok(())
}

/// Splits `key: value` only on a colon outside quotes followed by whitespace or end-of-line.
fn split_key_value(text: &str, line_number: usize) -> Result<Option<(String, &str)>, String> {
    let trimmed = text.trim_start();
    if trimmed.starts_with('[') || trimmed.starts_with('{') {
        return Ok(None);
    }
    let bytes = text.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else {
            match b {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                b':' => {
                    let at_end = i + 1 == bytes.len();
                    let followed_by_ws = !at_end && bytes[i + 1].is_ascii_whitespace();
                    if at_end || followed_by_ws {
                        let raw_key = text[..i].trim();
                        if raw_key.is_empty() {
                            return Err(format!("yaml line {line_number}: empty mapping key"));
                        }
                        let key = parse_key_scalar(raw_key, line_number)?;
                        return Ok(Some((key, &text[i + 1..])));
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    Ok(None)
}

fn parse_key_scalar(raw: &str, line_number: usize) -> Result<String, String> {
    if raw.starts_with('\'') || raw.starts_with('"') {
        parse_quoted_string(raw, line_number)
    } else {
        Ok(raw.to_owned())
    }
}

fn parse_inline_value(text: &str, line_number: usize) -> Result<Value, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed == "null" || trimmed == "~" {
        return Ok(Value::Null);
    }
    if trimmed.starts_with('[') {
        if !trimmed.ends_with(']') {
            return Err(format!("yaml line {line_number}: unterminated inline list"));
        }
        return parse_inline_list(&trimmed[1..trimmed.len() - 1], line_number);
    }
    if trimmed.starts_with('{') {
        if !trimmed.ends_with('}') {
            return Err(format!("yaml line {line_number}: unterminated inline map"));
        }
        return parse_inline_map(&trimmed[1..trimmed.len() - 1], line_number);
    }
    if trimmed.starts_with('\'') || trimmed.starts_with('"') {
        return Ok(Value::String(parse_quoted_string(trimmed, line_number)?));
    }
    if trimmed == "true" {
        return Ok(Value::Bool(true));
    }
    if trimmed == "false" {
        return Ok(Value::Bool(false));
    }
    if let Ok(int_val) = trimmed.parse::<i64>() {
        return Ok(Value::Number(Number::from(int_val)));
    }
    if let Ok(float_val) = trimmed.parse::<f64>()
        && float_val.is_finite()
        && let Some(num) = Number::from_f64(float_val)
    {
        return Ok(Value::Number(num));
    }
    Ok(Value::String(trimmed.to_owned()))
}

fn parse_inline_list(inner: &str, line_number: usize) -> Result<Value, String> {
    if inner.trim().is_empty() {
        return Ok(Value::Array(Vec::new()));
    }
    let parts = split_flow_items(inner, line_number)?;
    let mut items = Vec::with_capacity(parts.len());
    for part in parts {
        let part = part.trim();
        if part.is_empty() {
            return Err(format!(
                "yaml line {line_number}: empty item in inline list"
            ));
        }
        items.push(parse_inline_value(part, line_number)?);
    }
    Ok(Value::Array(items))
}

fn parse_inline_map(inner: &str, line_number: usize) -> Result<Value, String> {
    let mut map = Map::new();
    if inner.trim().is_empty() {
        return Ok(Value::Object(map));
    }
    let parts = split_flow_items(inner, line_number)?;
    for part in parts {
        let part = part.trim();
        let Some((key, val)) = split_key_value(part, line_number)? else {
            return Err(format!(
                "yaml line {line_number}: invalid inline map entry '{part}'"
            ));
        };
        if map
            .insert(key.clone(), parse_inline_value(val, line_number)?)
            .is_some()
        {
            return Err(format!("yaml line {line_number}: duplicate key '{key}'"));
        }
    }
    Ok(Value::Object(map))
}

fn split_flow_items(inner: &str, line_number: usize) -> Result<Vec<&str>, String> {
    let mut items = Vec::new();
    let bytes = inner.as_bytes();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else {
            match b {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                b'[' | b'{' => depth += 1,
                b']' | b'}' => {
                    if depth == 0 {
                        return Err(format!(
                            "yaml line {line_number}: unmatched closing bracket"
                        ));
                    }
                    depth -= 1;
                }
                b',' if depth == 0 => {
                    items.push(&inner[start..i]);
                    start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    if in_single || in_double || depth != 0 {
        return Err(format!(
            "yaml line {line_number}: malformed inline collection"
        ));
    }
    items.push(&inner[start..]);
    Ok(items)
}

fn parse_quoted_string(raw: &str, line_number: usize) -> Result<String, String> {
    if raw.starts_with('\'') {
        if raw.len() < 2 || !raw.ends_with('\'') {
            return Err(format!(
                "yaml line {line_number}: unterminated single-quoted string"
            ));
        }
        let body = &raw[1..raw.len() - 1];
        let mut out = String::with_capacity(body.len());
        let mut chars = body.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    chars.next();
                    out.push('\'');
                } else {
                    return Err(format!(
                        "yaml line {line_number}: unexpected quote inside single-quoted string"
                    ));
                }
            } else {
                out.push(ch);
            }
        }
        return Ok(out);
    }

    if raw.starts_with('"') {
        if raw.len() < 2 || !raw.ends_with('"') {
            return Err(format!(
                "yaml line {line_number}: unterminated double-quoted string"
            ));
        }
        let body = &raw[1..raw.len() - 1];
        let mut out = String::with_capacity(body.len());
        let mut chars = body.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                let Some(esc) = chars.next() else {
                    return Err(format!(
                        "yaml line {line_number}: trailing backslash in double-quoted string"
                    ));
                };
                match esc {
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => {
                        return Err(format!(
                            "yaml line {line_number}: unsupported escape '\\{other}' (use single quotes for raw Windows paths/regex)"
                        ));
                    }
                }
            } else if ch == '"' {
                return Err(format!(
                    "yaml line {line_number}: unexpected quote inside double-quoted string"
                ));
            } else {
                out.push(ch);
            }
        }
        return Ok(out);
    }

    Err(format!("yaml line {line_number}: expected quoted string"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_windows_paths_in_single_quotes() {
        let doc = parse_yaml(
            r#"
paths:
  - 'C:\Users\Public\'
  - 'C:\Windows\System32\svchost.exe'
  - '\AppData\Local\Temp\'
"#,
        )
        .unwrap();
        let arr = doc["paths"].as_array().unwrap();
        assert_eq!(arr[0], r"C:\Users\Public\");
        assert_eq!(arr[1], r"C:\Windows\System32\svchost.exe");
        assert_eq!(arr[2], r"\AppData\Local\Temp\");
    }

    #[test]
    fn preserves_colons_and_hashes_inside_urls_and_regexes() {
        let doc = parse_yaml(
            r#"
url: 'http://example.com:8080/a#frag' # trailing comment
script: 'javascript:alert(1)'
pattern: '(?i)-(e|ec|en|enc)\s+[A-Za-z0-9+/=]{16,}' # regex with colon and backslash
double_escaped: "C:\\Windows\\Temp\\#1"
"#,
        )
        .unwrap();
        assert_eq!(doc["url"], "http://example.com:8080/a#frag");
        assert_eq!(doc["script"], "javascript:alert(1)");
        assert_eq!(doc["pattern"], r"(?i)-(e|ec|en|enc)\s+[A-Za-z0-9+/=]{16,}");
        assert_eq!(doc["double_escaped"], r"C:\Windows\Temp\#1");
    }

    #[test]
    fn parses_inline_lists_and_maps_with_commas_and_colons() {
        let doc = parse_yaml(
            r#"
ports: [445, 3389, 5985, 22, 135]
flags: ['http://', 'https://', 'javascript:', 'a,b']
empty_list: []
meta: { group: PRC, weight: 6.5, enabled: true }
"#,
        )
        .unwrap();
        assert_eq!(doc["ports"].as_array().unwrap().len(), 5);
        assert_eq!(doc["flags"][3], "a,b");
        assert_eq!(doc["empty_list"].as_array().unwrap().len(), 0);
        assert_eq!(doc["meta"]["group"], "PRC");
        assert_eq!(doc["meta"]["weight"], 6.5);
        assert_eq!(doc["meta"]["enabled"], true);
    }

    #[test]
    fn parses_sequence_of_nested_mappings() {
        let doc = parse_yaml(
            r#"
rules:
  - id: PRC-01
    points: 6.5
    enabled: true
    params:
      names: ['svchost.exe', 'lsass.exe']
      allowed_prefixes:
        - 'c:\windows\system32\'
        - 'c:\windows\syswow64\'
  - id: NET-02
    points: 6.0
    params:
      ports: [445, 3389]
"#,
        )
        .unwrap();
        let rules = doc["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0]["id"], "PRC-01");
        assert_eq!(rules[0]["params"]["names"][1], "lsass.exe");
        assert_eq!(
            rules[0]["params"]["allowed_prefixes"][0],
            r"c:\windows\system32\"
        );
        assert_eq!(rules[1]["params"]["ports"][1], 3389);
    }

    #[test]
    fn parses_unquoted_urls_without_splitting_on_scheme_colon() {
        let doc = parse_yaml("endpoint: http://127.0.0.1:8080/test\n").unwrap();
        assert_eq!(doc["endpoint"], "http://127.0.0.1:8080/test");
    }

    #[test]
    fn parses_escaped_single_quote_inside_single_quoted_string() {
        let doc = parse_yaml("text: 'it''s safe'\n").unwrap();
        assert_eq!(doc["text"], "it's safe");
    }

    #[test]
    fn parses_zero_indented_sequence_under_mapping_key() {
        let doc = parse_yaml("items:\n- one\n- two\n").unwrap();
        assert_eq!(doc["items"][0], "one");
        assert_eq!(doc["items"][1], "two");
    }

    #[test]
    fn rejects_tabs_for_indentation() {
        let err = parse_yaml("a:\n\tb: 1\n").unwrap_err();
        assert!(err.contains("line 2") && err.contains("tabs"));
    }

    #[test]
    fn rejects_duplicate_keys() {
        let err = parse_yaml("a: 1\na: 2\n").unwrap_err();
        assert!(err.contains("line 2") && err.contains("duplicate key"));
    }

    #[test]
    fn rejects_unterminated_quotes_and_lists() {
        assert!(parse_yaml("a: 'unterminated\n").is_err());
        assert!(parse_yaml("a: [1, 2\n").is_err());
    }

    #[test]
    fn rejects_invalid_double_quote_escape() {
        let err = parse_yaml("path: \"C:\\Users\\Public\"\n").unwrap_err();
        assert!(err.contains("unsupported escape"));
    }

    #[test]
    fn parses_null_booleans_and_numbers() {
        let doc = parse_yaml("a: null\nb: ~\nc: false\nd: 42\ne: -3.5\n").unwrap();
        assert!(doc["a"].is_null());
        assert!(doc["b"].is_null());
        assert_eq!(doc["c"], false);
        assert_eq!(doc["d"], 42);
        assert_eq!(doc["e"], -3.5);
    }

    #[test]
    fn handles_crlf_and_document_markers() {
        let doc = parse_yaml("---\r\nversion: '1.0.0'\r\n...\r\n").unwrap();
        assert_eq!(doc["version"], "1.0.0");
    }

    #[test]
    fn ignores_hash_without_preceding_whitespace_in_unquoted_scalar() {
        let doc = parse_yaml("tag: rule#1 # actual comment\n").unwrap();
        assert_eq!(doc["tag"], "rule#1");
    }

    #[test]
    fn rejects_unexpected_indentation_in_mapping() {
        let err = parse_yaml("a: 1\n  b: 2\n").unwrap_err();
        assert!(err.contains("line 2"));
    }
}
