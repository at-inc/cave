//! Just enough XML for S3 responses: flat elements with text content, no attributes we care about, no CDATA.

/// Unescapes the five predefined entities and numeric references. `None` on anything else.
pub fn unescape(s: &str) -> Option<String> {
    if !s.contains('&') {
        return Some(s.to_string());
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let tail = &rest[i + 1..];
        let end = tail.find(';')?;
        let ent = &tail[..end];
        match ent {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ => {
                let code = if let Some(h) = ent.strip_prefix("#x").or_else(|| ent.strip_prefix("#X")) {
                    u32::from_str_radix(h, 16).ok()?
                } else {
                    ent.strip_prefix('#')?.parse().ok()?
                };
                out.push(char::from_u32(code)?);
            }
        }
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    Some(out)
}

/// The start of `<name>` or `<name attr…>` at or after `from` (not `<nameOther>`).
fn find_open(doc: &str, name: &str, from: usize) -> Option<(usize, usize)> {
    let mut at = from;
    loop {
        let i = at + doc.get(at..)?.find(&format!("<{name}"))?;
        let after = i + 1 + name.len();
        match doc.as_bytes().get(after) {
            Some(b'>') => return Some((i, after + 1)),
            Some(b' ' | b'\t' | b'\n' | b'\r') => {
                let close = after + doc[after..].find('>')?;
                return Some((i, close + 1));
            }
            Some(b'/') if doc.as_bytes().get(after + 1) == Some(&b'>') => {
                // `<name/>`: an empty element; callers see the `/>` and report an empty body.
                return Some((i, after + 2));
            }
            _ => at = after,
        }
    }
}

/// Every top-level occurrence of `<name>…</name>`, in document order, as `(name, inner)`.
pub fn elements<'a>(doc: &'a str, names: &[&'a str]) -> Option<Vec<(&'a str, &'a str)>> {
    let mut out = Vec::new();
    let mut at = 0;
    loop {
        let next = names.iter().filter_map(|n| find_open(doc, n, at).map(|(s, e)| (s, e, *n))).min_by_key(|(s, _, _)| *s);
        let Some((start, body, name)) = next else { break };
        if doc[start..body].ends_with("/>") {
            out.push((name, ""));
            at = body;
            continue;
        }
        let close = format!("</{name}>");
        let end = body + doc[body..].find(&close)?;
        out.push((name, &doc[body..end]));
        at = end + close.len();
    }
    Some(out)
}

/// Text of the first `<name>` child, unescaped.
pub fn child(inner: &str, name: &str) -> Option<String> {
    let (start, body) = find_open(inner, name, 0)?;
    if inner[start..body].ends_with("/>") {
        return Some(String::new());
    }
    let end = body + inner[body..].find(&format!("</{name}>"))?;
    unescape(inner[body..end].trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basics() {
        assert_eq!(unescape("a&amp;b&lt;&#x41;&#66;").as_deref(), Some("a&b<AB"));
        assert_eq!(unescape("a&bogus;"), None);
        let doc = r#"<R xmlns="x"><Version><Key>a</Key></Version><VersionIdMarker/><DeleteMarker><Key>b</Key></DeleteMarker><Version><Key>c</Key></Version></R>"#;
        let e = elements(doc, &["Version", "DeleteMarker"]).unwrap();
        assert_eq!(e.iter().map(|(n, i)| (*n, child(i, "Key").unwrap())).collect::<Vec<_>>(), vec![
            ("Version", "a".to_string()),
            ("DeleteMarker", "b".to_string()),
            ("Version", "c".to_string())
        ]);
        assert_eq!(child(doc, "VersionIdMarker").as_deref(), Some(""));
        assert_eq!(child(doc, "Missing"), None);
    }
}
