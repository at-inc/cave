//! RFC 8785 JSON Canonicalization Scheme over `serde_json::Value`.
//!
//! Object members are sorted by their UTF-16 code units, strings use the ECMAScript `JSON.stringify` escapes, and
//! numbers use ECMAScript number formatting. Every number this protocol signs is an integer below 2^53; other
//! numbers are formatted by `serde_json`, whose shortest round-trip output matches ECMAScript for normal values.

use serde_json::Value;

use crate::error::{Result, VaultError};

pub fn to_vec(value: &Value) -> Result<Vec<u8>> {
    let mut out = String::new();
    write(value, &mut out)?;
    Ok(out.into_bytes())
}

pub fn to_vec_of<T: serde::Serialize>(value: &T) -> Result<Vec<u8>> {
    to_vec(&serde_json::to_value(value).map_err(|_| VaultError::internal("serialize"))?)
}

/// JCS of `value` with the top-level `omit` keys removed (e.g. `sig`).
pub fn without(value: &Value, omit: &[&str]) -> Result<Vec<u8>> {
    let Value::Object(map) = value else { return Err(VaultError::invalid("expected an object")) };
    let mut map = map.clone();
    for key in omit {
        map.remove(*key);
    }
    to_vec(&Value::Object(map))
}

fn write(value: &Value, out: &mut String) -> Result<()> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            let f = n.as_f64().ok_or_else(|| VaultError::invalid("bad number"))?;
            if !f.is_finite() {
                return Err(VaultError::invalid("non-finite number"));
            }
            out.push_str(&es_number(f));
        }
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(key, out);
                out.push(':');
                write(&map[*key], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// ECMAScript `Number.prototype.toString` (RFC 8785 §3.2.2.3) from the shortest round-trip digits.
pub fn es_number(f: f64) -> String {
    if f == 0.0 {
        return "0".into();
    }
    let sign = if f < 0.0 { "-" } else { "" };
    // `{:e}` gives the shortest round-trip digits: "d.ddde±x".
    let sci = format!("{:e}", f.abs());
    let (mant, exp) = sci.split_once('e').expect("scientific form");
    let digits: String = mant.chars().filter(|c| *c != '.').collect();
    let k = digits.len() as i32;
    let n = exp.parse::<i32>().expect("exponent") + 1;
    let body = if k <= n && n <= 21 {
        format!("{digits}{}", "0".repeat((n - k) as usize))
    } else if 0 < n && n <= 21 {
        format!("{}.{}", &digits[..n as usize], &digits[n as usize..])
    } else if -6 < n && n <= 0 {
        format!("0.{}{digits}", "0".repeat((-n) as usize))
    } else {
        let e = n - 1;
        let es = if e >= 0 { format!("+{e}") } else { e.to_string() };
        if k == 1 {
            format!("{digits}e{es}")
        } else {
            format!("{}.{}e{es}", &digits[..1], &digits[1..])
        }
    };
    format!("{sign}{body}")
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sorts_by_utf16_and_escapes() {
        let v = json!({"b": 1, "a": [true, null, "x\n\u{1}"], "\u{20ac}": 2, "\u{1f600}": 3, "c": {"z": 0, "y": -5}});
        let s = String::from_utf8(to_vec(&v).unwrap()).unwrap();
        assert_eq!(s, "{\"a\":[true,null,\"x\\n\\u0001\"],\"b\":1,\"c\":{\"y\":-5,\"z\":0},\"\u{20ac}\":2,\"\u{1f600}\":3}");
    }

    #[test]
    fn rfc8785_numbers() {
        let v: Value = serde_json::from_str("[1.0, 1e3, 0.5, 1764000000000]").unwrap();
        assert_eq!(String::from_utf8(to_vec(&v).unwrap()).unwrap(), "[1,1000,0.5,1764000000000]");
    }
}
