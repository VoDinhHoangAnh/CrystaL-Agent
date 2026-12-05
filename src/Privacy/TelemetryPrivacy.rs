use super::{canonical_key, is_command_line_key, is_secret_key, redact};
use quick_xml::{
    Reader, Writer,
    events::{BytesEnd, BytesStart, BytesText, Event},
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;

const INVALID: &str = "privacy: payload could not be sanitized; event not committed";
const LIMIT: usize = 64;
const MAX_XML_BYTES: usize = 4 * 1024 * 1024;
const OMITTED_TEXT: &str = "[OMITTED: ambiguous telemetry text]";

// Recognize a JSON-shaped CLI carrier before interpreting quote escapes. This
// deliberately excludes PowerShell type/statement prefixes and ordinary paths.
fn escaped_json_prefix(text: &str) -> bool {
    let prefix = text.trim_start_matches(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '[' | '{' | ',' | '-' | '.' | '0'
                    ..='9' | 't' | 'r' | 'u' | 'e' | 'f' | 'a' | 'l' | 's' | 'n'
            )
    });
    prefix.starts_with('\\') && prefix.trim_start_matches('\\').starts_with('"')
}

fn decode_cli_json(text: &str) -> Result<(Value, usize), String> {
    let mut decoded = String::new();
    let mut chars = text.char_indices().peekable();
    let mut stack = Vec::new();
    let mut string = false;
    while let Some((offset, ch)) = chars.next() {
        if offset > MAX_XML_BYTES || stack.len() > LIMIT {
            return Err(INVALID.into());
        }
        if ch == '\\' {
            let mut count = 1;
            while chars.peek().is_some_and(|(_, c)| *c == '\\') {
                chars.next();
                count += 1;
            }
            if chars.peek().is_some_and(|(_, c)| *c == '"') {
                if count % 2 == 0 {
                    return Err(INVALID.into());
                }
                chars.next();
                let json_slashes = count / 2;
                decoded.push_str(&"\\".repeat(json_slashes));
                decoded.push('"');
                if json_slashes % 2 == 0 {
                    string = !string;
                }
            } else {
                decoded.push_str(&"\\".repeat(count));
            }
            continue;
        }
        if ch == '"' {
            return Err(INVALID.into());
        }
        decoded.push(ch);
        if string {
            continue;
        }
        match ch {
            '{' | '[' => stack.push(ch),
            '}' | ']' => {
                if stack.pop() != Some(if ch == '}' { '{' } else { '[' }) {
                    return Err(INVALID.into());
                }
                if stack.is_empty() {
                    let end = offset + ch.len_utf8();
                    if text[end..].chars().next().is_some_and(|c| {
                        !c.is_whitespace() && !matches!(c, '"' | '\'' | ';' | '|' | '&' | ')')
                    }) {
                        return Err(INVALID.into());
                    }
                    let value: Value = serde_json::from_str(&decoded).map_err(|_| INVALID)?;
                    return Ok((value, end));
                }
            }
            _ => {}
        }
    }
    Err(INVALID.into())
}

fn encode_cli_json(text: &str) -> String {
    let mut result = String::new();
    let mut slashes = 0;
    for ch in text.chars() {
        if ch == '\\' {
            slashes += 1;
            continue;
        }
        result.push_str(&"\\".repeat(if ch == '"' { 2 * slashes + 1 } else { slashes }));
        result.push(ch);
        slashes = 0;
    }
    result.push_str(&"\\".repeat(slashes));
    result
}

/// Immutable policy captured by each sink. Direct callers default to omitting command lines.
/// Secret protection is mandatory, independently of PBRA_REDACT_CMDLINE.
#[derive(Clone, Copy, Debug, Default)]
pub struct PrivacyPolicy {
    pub collect_command_line: bool,
}

impl PrivacyPolicy {
    // Text fields have no document contract. Failure to interpret their contents
    // must erase the complete value, including any unrecognized secret suffix.
    fn telemetry_text(&self, text: &str, depth: usize) -> String {
        self.text(text, depth)
            .unwrap_or_else(|_| OMITTED_TEXT.into())
    }
    pub fn sanitize<T: Serialize + DeserializeOwned>(&self, input: &T) -> Result<T, String> {
        self.sanitize_at_depth(input, 0)
    }

    /// Validate with the same nesting budget the value will have in its persisted carrier.
    pub(crate) fn sanitize_at_depth<T: Serialize + DeserializeOwned>(
        &self,
        input: &T,
        depth: usize,
    ) -> Result<T, String> {
        let mut value = serde_json::to_value(input).map_err(|_| INVALID)?;
        self.json(&mut value, depth)?;
        serde_json::from_value(value).map_err(|_| INVALID.into())
    }

    fn text(&self, text: &str, depth: usize) -> Result<String, String> {
        if depth > LIMIT {
            return Err(INVALID.into());
        }
        // Arbitrary text has no document contract. Recognize complete JSON spans,
        // including after log prefixes, rather than inferring a document from a token.
        // Malformed object/member or array/composite syntax is rejected. Bracketed
        // labels, dates, IPv6 and PowerShell type expressions remain protected text.
        let mut result = String::new();
        let mut copied = 0;
        for (start, ch) in text.char_indices() {
            if start < copied || !matches!(ch, '{' | '[' | '<') {
                continue;
            }
            if let Some(span) = super::secret_span_containing(&text[copied..], start - copied) {
                result.push_str(&redact(&text[copied..copied + span.start]).0);
                result.push_str("[REDACTED]");
                copied += span.end;
                continue;
            }
            let tail = &text[start..];
            if ch == '<' {
                if has_xml_evidence(tail) {
                    let length = xml_span_len(tail)?;
                    result.push_str(&redact(&text[copied..start]).0);
                    result.push_str(&self.xml(&tail[..length], depth + 1)?);
                    copied = start + length;
                }
                continue;
            }
            let mut stream = serde_json::Deserializer::from_str(tail).into_iter::<Value>();
            if let Some(Ok(mut value)) = stream.next() {
                let original = value.clone();
                self.json(&mut value, depth + 1)?;
                result.push_str(&redact(&text[copied..start]).0);
                if value == original {
                    // Safe structured text may also be an identifier or log prefix.
                    // Preserve its spelling, including whitespace, when unchanged.
                    result.push_str(&tail[..stream.byte_offset()]);
                } else {
                    result.push_str(&serde_json::to_string(&value).map_err(|_| INVALID)?);
                }
                copied = start + stream.byte_offset();
            } else {
                if escaped_json_prefix(tail) {
                    let (mut value, length) = decode_cli_json(tail)?;
                    let prefix = &text[..start];
                    if let Some(before_quote) = prefix.strip_suffix('"')
                        && (before_quote.is_empty()
                            || before_quote.ends_with(|c: char| c.is_whitespace() || c == '='))
                        && !tail[length..].starts_with('"')
                    {
                        return Err(INVALID.into());
                    }
                    let original = value.clone();
                    self.json(&mut value, depth + 1)?;
                    result.push_str(&redact(&text[copied..start]).0);
                    if original == value {
                        result.push_str(&tail[..length]);
                    } else {
                        result.push_str(&encode_cli_json(
                            &serde_json::to_string(&value).map_err(|_| INVALID)?,
                        ));
                    }
                    copied = start + length;
                    continue;
                }
                let body = tail[1..].trim_start();
                let array_body = body.split(']').next().unwrap_or(body);
                let scalar_array = array_body.split_once(',').is_some_and(|(first, _)| {
                    matches!(
                        serde_json::from_str::<Value>(first.trim()),
                        Ok(Value::Number(_) | Value::Bool(_) | Value::Null)
                    )
                });
                // In arbitrary text, an object needs member syntax, not just a
                // brace followed by a type expression, string or nested block.
                // Inner spans are still scanned, so malformed nested carriers
                // cannot hide behind an accepted script block. Explicit payload
                // and XML carriers are validated separately in json().
                let object_member = if ch == '{' && body.starts_with('"') {
                    let mut key = serde_json::Deserializer::from_str(body).into_iter::<String>();
                    let end = match key.next() {
                        Some(Ok(_))
                            if !body[..key.byte_offset()].contains('`')
                                || body[key.byte_offset()..].trim_start().starts_with(':') =>
                        {
                            Some(key.byte_offset())
                        }
                        // Backslashes in PowerShell quoted paths are literal.
                        // Recognize a closed text statement without interpreting
                        // an invalid JSON string/key as a structured value.
                        _ => {
                            let mut escaped = false;
                            body[1..].char_indices().find_map(|(offset, ch)| {
                                if escaped {
                                    escaped = false;
                                    None
                                } else if ch == '`' {
                                    escaped = true;
                                    None
                                } else if ch == '"' {
                                    Some(offset + 2)
                                } else {
                                    None
                                }
                            })
                        }
                    };
                    // Only clear statement delimiters disambiguate a
                    // quoted statement. Missing colons/unterminated members stay
                    // fail-closed, including escaped sensitive JSON keys.
                    end.is_none_or(|end| {
                        let rest = &body[end..];
                        !rest.trim_start().starts_with(['}', ';', '|', '&'])
                    })
                } else {
                    false
                };
                if object_member || ch == '[' && (body.starts_with(['"', '{', '[']) || scalar_array)
                {
                    return Err(INVALID.into());
                }
            }
        }
        result.push_str(&redact(&text[copied..]).0);
        Ok(result)
    }

    fn json(&self, value: &mut Value, depth: usize) -> Result<(), String> {
        if depth > LIMIT {
            return Err(INVALID.into());
        }
        match value {
            Value::Object(map) => {
                let logical: Vec<&str> = map
                    .iter()
                    .filter(|(key, _)| matches!(canonical_key(key).as_str(), "name" | "key"))
                    .filter_map(|(_, value)| value.as_str())
                    .collect();
                let named_command = logical.iter().any(|key| is_command_line_key(key));
                let named_secret = logical.iter().any(|key| is_secret_key(key));
                if !self.collect_command_line && named_command {
                    map.retain(|key, _| matches!(canonical_key(key).as_str(), "name" | "key"));
                } else if named_secret {
                    for (key, value) in map.iter_mut() {
                        if !matches!(canonical_key(key).as_str(), "name" | "key") {
                            *value = Value::String("[REDACTED]".into());
                        }
                    }
                }
                // Remove the entire command value (including nested objects), not just known DTO fields.
                map.retain(|key, _| self.collect_command_line || !is_command_line_key(key));
                let old = std::mem::take(map);
                for (key, mut value) in old {
                    if canonical_key(&key) == "lasterror" && !value.is_null() {
                        value = Value::String(
                            "collector error details omitted by privacy policy".into(),
                        );
                    } else if canonical_key(&key) == "xml" && !value.is_null() {
                        value = Value::String(self.xml(value.as_str().ok_or(INVALID)?, depth + 1)?);
                    } else if canonical_key(&key) == "payload" && !value.is_null() {
                        // Payload is a structural carrier, including explicitly encoded JSON.
                        if let Value::String(text) = &value {
                            value = serde_json::from_str(text).map_err(|_| INVALID)?;
                        }
                        if !value.is_object() && !value.is_array() {
                            return Err(INVALID.into());
                        }
                        self.json(&mut value, depth + 1)?;
                    } else if is_secret_key(&key) {
                        value = Value::String("[REDACTED]".into());
                    } else if (is_command_line_key(&key)
                        || named_command && !matches!(canonical_key(&key).as_str(), "name" | "key"))
                        && value.is_string()
                    {
                        value =
                            Value::String(self.telemetry_text(value.as_str().unwrap(), depth + 1));
                    } else {
                        self.json(&mut value, depth + 1)?;
                    }
                    let safe_key = redact(&key).0;
                    if map.insert(safe_key, value).is_some() {
                        return Err(INVALID.into());
                    }
                }
            }
            Value::Array(array) => {
                for value in array {
                    self.json(value, depth + 1)?;
                }
            }
            Value::String(text) => *text = self.text(text, depth + 1)?,
            _ => {}
        }
        Ok(())
    }

    pub fn xml(&self, xml: &str, depth: usize) -> Result<String, String> {
        if depth > LIMIT || xml.len() > MAX_XML_BYTES {
            return Err(INVALID.into());
        }
        let mut reader = Reader::from_str(xml);
        reader.config_mut().check_comments = true;
        reader.config_mut().expand_empty_elements = true;
        let mut stack: Vec<Node> = vec![];
        let mut root = None;
        loop {
            match reader.read_event().map_err(|_| INVALID)? {
                Event::Start(e) => {
                    if stack.len() + depth > LIMIT {
                        return Err(INVALID.into());
                    }
                    let name = std::str::from_utf8(e.name().as_ref())
                        .map_err(|_| INVALID)?
                        .to_owned();
                    let mut attrs = vec![];
                    for attr in e.attributes() {
                        let attr = attr.map_err(|_| INVALID)?;
                        attrs.push((
                            std::str::from_utf8(attr.key.as_ref())
                                .map_err(|_| INVALID)?
                                .to_owned(),
                            attr.decode_and_unescape_value(reader.decoder())
                                .map_err(|_| INVALID)?
                                .into_owned(),
                        ));
                    }
                    stack.push(Node {
                        name,
                        attrs,
                        parts: vec![],
                    });
                    // Empty elements are expanded by the reader below.
                }
                Event::End(_) => {
                    let node = stack.pop().ok_or(INVALID)?;
                    if let Some(parent) = stack.last_mut() {
                        parent.parts.push(Part::Node(node));
                    } else if root.replace(node).is_some() {
                        return Err(INVALID.into());
                    }
                }
                Event::Text(e) => append_text(&mut stack, &e.xml_content().map_err(|_| INVALID)?)?,
                Event::CData(e) => append_text(&mut stack, &e.decode().map_err(|_| INVALID)?)?,
                Event::GeneralRef(e) => {
                    let entity = format!("&{};", e.decode().map_err(|_| INVALID)?);
                    let decoded = quick_xml::escape::unescape(&entity).map_err(|_| INVALID)?;
                    append_text(&mut stack, &decoded)?;
                }
                // Non-telemetry carriers are omitted; DTD/custom entities are rejected, never expanded.
                Event::Comment(_) | Event::PI(_) | Event::Decl(_) => {}
                Event::DocType(_) => return Err(INVALID.into()),
                Event::Empty(_) => return Err(INVALID.into()),
                Event::Eof => break,
            }
        }
        if !stack.is_empty() {
            return Err(INVALID.into());
        }
        let mut root = root.ok_or(INVALID)?;
        if !self.protect_node(&mut root, depth + 1)? {
            return Err(INVALID.into());
        }
        self.redact_node(&mut root, depth + 1)?;
        let mut writer = Writer::new(Vec::new());
        root.write(&mut writer)?;
        String::from_utf8(writer.into_inner()).map_err(|_| INVALID.into())
    }

    // First pass establishes structural protection for the entire tree. No text
    // join can subsequently see an original secret/opted-out descendant value.
    fn protect_node(&self, node: &mut Node, depth: usize) -> Result<bool, String> {
        let logical: Vec<&str> = node
            .attrs
            .iter()
            .filter(|(key, _)| matches!(canonical_key(key).as_str(), "name" | "key"))
            .map(|(_, value)| value.as_str())
            .collect();
        if !self.collect_command_line
            && (is_command_line_key(&node.name)
                || logical.iter().any(|key| is_command_line_key(key)))
        {
            return Ok(false);
        }
        let secret = is_secret_key(&node.name) || logical.iter().any(|key| is_secret_key(key));
        for (key, value) in &mut node.attrs {
            if is_secret_key(key)
                || secret && !matches!(canonical_key(key).as_str(), "name" | "key")
            {
                *value = "[REDACTED]".into();
            } else if !self.collect_command_line && is_command_line_key(key) {
                *value = "[OMITTED]".into();
            } else {
                *value = self.telemetry_text(value, depth + 1);
            }
        }
        if secret {
            node.parts = vec![Part::Text("[REDACTED]".into())];
            return Ok(true);
        }
        let mut parts = vec![];
        for part in std::mem::take(&mut node.parts) {
            match part {
                Part::Node(mut child) => {
                    if self.protect_node(&mut child, depth + 1)? {
                        parts.push(Part::Node(child));
                    }
                }
                Part::Text(text) => parts.push(Part::Text(text)),
            }
        }
        node.parts = parts;
        Ok(true)
    }

    fn redact_node(&self, node: &mut Node, depth: usize) -> Result<(), String> {
        // Named EventData fields are textual telemetry. Explicit XML structure
        // was already parsed strictly; a failed embedded-text interpretation may
        // omit this field without losing System metadata or the whole event.
        if node.is_named_field() {
            let mut candidate = node.clone();
            if self.redact_node_inner(&mut candidate, depth).is_ok() {
                *node = candidate;
            } else {
                node.parts = vec![Part::Text(OMITTED_TEXT.into())];
            }
            return Ok(());
        }
        self.redact_node_inner(node, depth)
    }

    fn redact_node_inner(&self, node: &mut Node, depth: usize) -> Result<(), String> {
        let named = node.is_named_field();
        let container = node.is_container();
        let mut output = vec![];
        let mut run = vec![];
        for part in std::mem::take(&mut node.parts) {
            let inline = !container
                && match &part {
                    Part::Text(_) => true,
                    Part::Node(child) => child.is_inline(named),
                };
            if inline {
                run.push(part);
            } else {
                self.redact_run(&mut run, &mut output, depth)?;
                let mut part = part;
                match &mut part {
                    Part::Node(child) => self.redact_node(child, depth + 1)?,
                    Part::Text(text) => *text = self.text(text, depth + 1)?,
                }
                output.push(part);
            }
        }
        self.redact_run(&mut run, &mut output, depth)?;
        node.parts = output;
        Ok(())
    }

    fn redact_run(
        &self,
        run: &mut Vec<Part>,
        output: &mut Vec<Part>,
        depth: usize,
    ) -> Result<(), String> {
        if run.is_empty() {
            return Ok(());
        }
        let text: String = run
            .iter()
            .map(|part| match part {
                Part::Text(text) => text.clone(),
                Part::Node(child) => child.text(),
            })
            .collect();
        let safe = self.text(&text, depth + 1)?;
        if safe != text {
            // Retain markup and sanitized attributes. Replace the joined value
            // once, clearing every original fragment so no suffix can survive.
            let mut replacement = Some(safe);
            replace_text(run, &mut replacement);
        }
        output.append(run);
        Ok(())
    }
}

// Arbitrary text needs local markup evidence. Operators and placeholders must
// not become XML just because an assignment or another document occurs later.
// Explicit XML carriers bypass this heuristic and always use strict parsing.
fn has_xml_evidence(text: &str) -> bool {
    let body = &text[1..];
    if body.starts_with(['!', '?']) {
        return true;
    }
    if !body.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
        return false;
    }
    let name_end = body
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':')))
        .unwrap_or(body.len());
    let name = &body[..name_end];
    let rest = &body[name_end..];
    if !rest.is_empty() && !rest.starts_with(|c: char| c.is_whitespace() || matches!(c, '/' | '>'))
    {
        return false;
    }
    let opening = rest.split(['<', '>']).next().unwrap_or(rest);
    let attribute = opening.trim_start();
    let attribute_end = attribute
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':')))
        .unwrap_or(attribute.len());
    let has_attribute = opening.starts_with(char::is_whitespace)
        && attribute.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && attribute[attribute_end..].trim_start().starts_with('=');
    let closing = format!("</{name}");
    let has_closing = rest.match_indices(&closing).any(|(offset, _)| {
        rest[offset + closing.len()..].starts_with(|c: char| c.is_whitespace() || c == '>')
    }) || rest
        .split_once('<')
        .is_some_and(|(_, markup)| markup.starts_with('/'));
    let known_element = matches!(
        canonical_key(name).as_str(),
        "event" | "system" | "eventdata" | "userdata" | "data" | "message"
    ) || is_secret_key(name)
        || is_command_line_key(name);
    // A recognized name alone is also an ordinary Windows placeholder.
    // Keep truncated tags and directly attached element bodies strict, without
    // treating later prose/CLI assignments as part of the placeholder's body.
    let truncated = known_element
        && match rest.split_once('>') {
            None => true,
            Some((_, content)) => !content.is_empty() && !content.starts_with(char::is_whitespace),
        };
    has_attribute || opening.trim_end().ends_with('/') || has_closing || truncated
}

// Locate a complete embedded XML root without interpreting arbitrary trailing
// prose as part of that document. The extracted span is then strictly sanitized.
fn xml_span_len(text: &str) -> Result<usize, String> {
    let mut reader = Reader::from_str(text);
    reader.config_mut().expand_empty_elements = true;
    let mut depth = 0usize;
    loop {
        match reader.read_event().map_err(|_| INVALID)? {
            Event::Start(_) => {
                depth += 1;
                if depth > LIMIT {
                    return Err(INVALID.into());
                }
            }
            Event::End(_) => {
                depth = depth.checked_sub(1).ok_or(INVALID)?;
                if depth == 0 {
                    return Ok(reader.buffer_position() as usize);
                }
            }
            Event::DocType(_) | Event::Eof => return Err(INVALID.into()),
            _ => {}
        }
    }
}

#[derive(Clone)]
struct Node {
    name: String,
    attrs: Vec<(String, String)>,
    parts: Vec<Part>,
}
#[derive(Clone)]
enum Part {
    Text(String),
    Node(Node),
}
impl Node {
    fn is_named_field(&self) -> bool {
        matches!(canonical_key(&self.name).as_str(), "data" | "message")
            || is_command_line_key(&self.name)
            || self
                .attrs
                .iter()
                .any(|(key, _)| matches!(canonical_key(key).as_str(), "name" | "key"))
    }
    fn is_container(&self) -> bool {
        matches!(
            canonical_key(&self.name).as_str(),
            "event" | "system" | "eventdata" | "userdata"
        )
    }
    fn is_inline(&self, custom: bool) -> bool {
        (custom
            || matches!(
                canonical_key(&self.name).as_str(),
                "b" | "i" | "em" | "strong" | "span" | "u" | "s" | "code"
            ))
            && !is_secret_key(&self.name)
            && !is_command_line_key(&self.name)
            && !matches!(
                canonical_key(&self.name).as_str(),
                "event" | "system" | "eventdata" | "userdata" | "data" | "message"
            )
            && !self
                .attrs
                .iter()
                .any(|(key, _)| matches!(canonical_key(key).as_str(), "name" | "key"))
            && self.parts.iter().all(|part| match part {
                Part::Text(_) => true,
                Part::Node(child) => child.is_inline(custom),
            })
    }
    fn text(&self) -> String {
        self.parts
            .iter()
            .map(|p| match p {
                Part::Text(t) => t.clone(),
                Part::Node(n) => n.text(),
            })
            .collect()
    }
    fn write(&self, writer: &mut Writer<Vec<u8>>) -> Result<(), String> {
        let mut start = BytesStart::new(&self.name);
        for (key, value) in &self.attrs {
            start.push_attribute((key.as_str(), value.as_str()));
        }
        writer
            .write_event(Event::Start(start))
            .map_err(|_| INVALID)?;
        for part in &self.parts {
            match part {
                Part::Node(node) => node.write(writer)?,
                Part::Text(text) => writer
                    .write_event(Event::Text(BytesText::new(text)))
                    .map_err(|_| INVALID)?,
            }
        }
        writer
            .write_event(Event::End(BytesEnd::new(&self.name)))
            .map_err(|_| INVALID)?;
        Ok(())
    }
}
fn replace_text(parts: &mut [Part], replacement: &mut Option<String>) {
    for part in parts {
        match part {
            Part::Text(text) => *text = replacement.take().unwrap_or_default(),
            Part::Node(child) => replace_text(&mut child.parts, replacement),
        }
    }
}
fn append_text(stack: &mut [Node], text: &str) -> Result<(), String> {
    if let Some(node) = stack.last_mut() {
        if let Some(Part::Text(previous)) = node.parts.last_mut() {
            previous.push_str(text);
        } else {
            node.parts.push(Part::Text(text.into()));
        }
    } else if !text.trim().is_empty() {
        return Err(INVALID.into());
    }
    Ok(())
}
