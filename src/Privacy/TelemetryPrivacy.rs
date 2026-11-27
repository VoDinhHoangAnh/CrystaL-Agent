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

/// Immutable policy captured by each sink. Direct callers default to omitting command lines.
/// Secret protection is mandatory, independently of PBRA_REDACT_CMDLINE.
#[derive(Clone, Copy, Debug, Default)]
pub struct PrivacyPolicy {
    pub collect_command_line: bool,
}

impl PrivacyPolicy {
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
        let trimmed = text.trim();
        let guid = uuid::Uuid::parse_str(trimmed.trim_matches(['{', '}'])).is_ok();
        if trimmed.starts_with('{') && !guid
            || trimmed.starts_with('[')
                && !trimmed.starts_with("[REDACTED]")
                && !trimmed.starts_with("[OMITTED]")
        {
            if let Ok(mut value) = serde_json::from_str::<Value>(trimmed) {
                self.json(&mut value, depth + 1)?;
                return serde_json::to_string(&value).map_err(|_| INVALID.into());
            }
            // JSON syntax evidence, unlike PowerShell blocks, type names and IPv6 literals.
            let body = trimmed[1..].trim_start();
            if body.starts_with(['"', '{', '['])
                || trimmed.starts_with('[')
                    && (body.starts_with(|c: char| c.is_ascii_digit() || c == '-')
                        || ["true", "false", "null"]
                            .iter()
                            .any(|s| body.starts_with(s)))
            {
                return Err(INVALID.into());
            }
        }
        if trimmed.starts_with('<')
            && (trimmed.contains("</")
                || trimmed.contains("/>")
                || trimmed.starts_with("<!")
                || trimmed.starts_with("<?")
                || trimmed.contains('=')
                || trimmed.find('>').is_some_and(|end| end + 1 < trimmed.len()))
        {
            return self.xml(text, depth + 1);
        }
        Ok(redact(text).0)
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
                    } else if canonical_key(&key) == "xml" && value.is_string() {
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
        if !self.node(&mut root, depth + 1)? {
            return Err(INVALID.into());
        }
        let mut writer = Writer::new(Vec::new());
        root.write(&mut writer)?;
        String::from_utf8(writer.into_inner()).map_err(|_| INVALID.into())
    }

    fn node(&self, node: &mut Node, depth: usize) -> Result<bool, String> {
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
                *value = self.text(value, depth + 1)?;
            }
        }
        if secret {
            node.parts = vec![Part::Text("[REDACTED]".into())];
            return Ok(true);
        }
        // Join original text before fragment redaction can remove a secret's label.
        // Only a logical field can join inline markup; containers retain all fields.
        if node.is_text_field() {
            let text = node.text();
            let safe = self.text(&text, depth + 1)?;
            if safe != text {
                node.parts = vec![Part::Text(safe)];
                return Ok(true);
            }
        }
        let mut parts = vec![];
        for part in std::mem::take(&mut node.parts) {
            match part {
                Part::Node(mut child) => {
                    if self.node(&mut child, depth + 1)? {
                        parts.push(Part::Node(child));
                    }
                }
                Part::Text(text) => parts.push(Part::Text(self.text(&text, depth + 1)?)),
            }
        }
        node.parts = parts;
        Ok(true)
    }
}

struct Node {
    name: String,
    attrs: Vec<(String, String)>,
    parts: Vec<Part>,
}
enum Part {
    Text(String),
    Node(Node),
}
impl Node {
    fn is_text_field(&self) -> bool {
        let named = matches!(canonical_key(&self.name).as_str(), "data" | "message")
            || is_command_line_key(&self.name)
            || self
                .attrs
                .iter()
                .any(|(key, _)| matches!(canonical_key(key).as_str(), "name" | "key"));
        !matches!(
            canonical_key(&self.name).as_str(),
            "event" | "system" | "eventdata" | "userdata"
        ) && self.parts.iter().all(|part| match part {
            Part::Text(_) => true,
            Part::Node(child) => {
                (named
                    || matches!(
                        canonical_key(&child.name).as_str(),
                        "b" | "i" | "em" | "strong" | "span" | "u" | "s" | "code"
                    ))
                    && child.is_inline()
            }
        })
    }
    fn is_inline(&self) -> bool {
        !matches!(
            canonical_key(&self.name).as_str(),
            "event" | "system" | "eventdata" | "userdata" | "data" | "message"
        ) && !self
            .attrs
            .iter()
            .any(|(key, _)| matches!(canonical_key(key).as_str(), "name" | "key"))
            && self.parts.iter().all(|part| match part {
                Part::Text(_) => true,
                Part::Node(child) => child.is_inline(),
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
