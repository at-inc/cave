//! Shipside JSON (FORMAT.md §2): a strict subset of RFC 8259, and its
//! canonical form.
//!
//! The parser accepts exactly the Shipside grammar: a top-level object,
//! printable-ASCII strings with only the `\"` and `\\` escapes, non-negative
//! integers up to 2^53 - 1 without leading zeros, `true` and `false`, no
//! duplicate keys, nesting depth at most 32. Recursion is bounded by that
//! depth, so parsing never overflows the stack.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

/// Maximum nesting depth of objects and arrays; the top-level object is depth 1.
pub const MAX_DEPTH: usize = 32;

/// Largest integer allowed in Shipside JSON (2^53 - 1).
pub const MAX_INTEGER: u64 = 9_007_199_254_740_991;

/// A parsed Shipside JSON value.
///
/// Object members are kept in a map ordered by key bytes, which is the
/// canonical member order. Strings hold printable ASCII only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// `true` or `false`.
    Bool(bool),
    /// A non-negative integer of at most [`MAX_INTEGER`].
    Int(u64),
    /// A string of bytes 0x20 to 0x7E (escapes already resolved).
    Str(String),
    /// An array.
    Array(Vec<Value>),
    /// An object with unique keys.
    Object(BTreeMap<String, Value>),
}

/// The input is not Shipside JSON.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JsonError;

impl core::fmt::Display for JsonError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("not Shipside JSON")
    }
}

impl Value {
    /// The object members, if this is an object.
    pub fn as_object(&self) -> Option<&BTreeMap<String, Value>> {
        match self {
            Value::Object(o) => Some(o),
            _ => None,
        }
    }

    /// The elements, if this is an array.
    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }

    /// The string, if this is a string.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    /// The integer, if this is an integer.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Value::Int(n) => Some(*n),
            _ => None,
        }
    }

    /// The boolean, if this is a boolean.
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Member `key` of an object.
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.as_object().and_then(|o| o.get(key))
    }
}

/// Parse a Shipside JSON document. The top-level value must be an object.
pub fn parse(input: &[u8]) -> Result<Value, JsonError> {
    let mut p = Parser { s: input, i: 0 };
    p.skip_ws();
    if p.peek() != Some(b'{') {
        return Err(JsonError);
    }
    let v = p.value(1)?;
    p.skip_ws();
    if p.i != input.len() {
        return Err(JsonError);
    }
    Ok(v)
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let c = self.peek()?;
        // i < s.len() <= isize::MAX, so this cannot overflow.
        self.i = self.i.saturating_add(1);
        Some(c)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i = self.i.saturating_add(1);
        }
    }

    fn eat(&mut self, c: u8) -> Result<(), JsonError> {
        if self.bump() == Some(c) {
            Ok(())
        } else {
            Err(JsonError)
        }
    }

    fn literal(&mut self, word: &[u8]) -> Result<(), JsonError> {
        for &c in word {
            self.eat(c)?;
        }
        Ok(())
    }

    /// Parse a value; `depth` is the depth a container starting here would have.
    fn value(&mut self, depth: usize) -> Result<Value, JsonError> {
        match self.peek() {
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => Ok(Value::Str(self.string()?)),
            Some(b't') => {
                self.literal(b"true")?;
                Ok(Value::Bool(true))
            }
            Some(b'f') => {
                self.literal(b"false")?;
                Ok(Value::Bool(false))
            }
            Some(b'0'..=b'9') => self.number(),
            _ => Err(JsonError),
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, JsonError> {
        if depth > MAX_DEPTH {
            return Err(JsonError);
        }
        self.eat(b'{')?;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.eat(b'}')?;
            return Ok(Value::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(JsonError);
            }
            let key = self.string()?;
            self.skip_ws();
            self.eat(b':')?;
            self.skip_ws();
            let v = self.value(depth.saturating_add(1))?;
            if map.contains_key(&key) {
                return Err(JsonError);
            }
            map.insert(key, v);
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b'}') => return Ok(Value::Object(map)),
                _ => return Err(JsonError),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, JsonError> {
        if depth > MAX_DEPTH {
            return Err(JsonError);
        }
        self.eat(b'[')?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.eat(b']')?;
            return Ok(Value::Array(items));
        }
        loop {
            self.skip_ws();
            items.push(self.value(depth.saturating_add(1))?);
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b']') => return Ok(Value::Array(items)),
                _ => return Err(JsonError),
            }
        }
    }

    fn string(&mut self) -> Result<String, JsonError> {
        self.eat(b'"')?;
        let mut out = String::new();
        loop {
            match self.bump() {
                None => return Err(JsonError),
                Some(b'"') => return Ok(out),
                Some(b'\\') => match self.bump() {
                    Some(c @ (b'"' | b'\\')) => out.push(char::from(c)),
                    _ => return Err(JsonError),
                },
                Some(c @ 0x20..=0x7e) => out.push(char::from(c)),
                Some(_) => return Err(JsonError),
            }
        }
    }

    fn number(&mut self) -> Result<Value, JsonError> {
        if self.peek() == Some(b'0') {
            self.eat(b'0')?;
            if matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError);
            }
            return Ok(Value::Int(0));
        }
        let mut n: u64 = 0;
        while let Some(c @ b'0'..=b'9') = self.peek() {
            self.i = self.i.saturating_add(1);
            n = n
                .checked_mul(10)
                .and_then(|n| n.checked_add(u64::from(c.wrapping_sub(b'0'))))
                .filter(|&n| n <= MAX_INTEGER)
                .ok_or(JsonError)?;
        }
        Ok(Value::Int(n))
    }
}

/// Serialize a value in canonical form (FORMAT.md §2): no whitespace, members
/// sorted by key bytes, only the `\"` and `\\` escapes, shortest integers.
///
/// Values produced by [`parse`] are at most 32 levels deep; callers that
/// build values themselves are responsible for keeping them shallow.
pub fn canonicalize(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    write_value(v, &mut out);
    out
}

fn write_value(v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Int(n) => write_u64(*n, out),
        Value::Str(s) => write_string(s, out),
        Value::Array(items) => {
            out.push(b'[');
            for (k, item) in items.iter().enumerate() {
                if k > 0 {
                    out.push(b',');
                }
                write_value(item, out);
            }
            out.push(b']');
        }
        Value::Object(map) => {
            out.push(b'{');
            for (k, (key, item)) in map.iter().enumerate() {
                if k > 0 {
                    out.push(b',');
                }
                write_string(key, out);
                out.push(b':');
                write_value(item, out);
            }
            out.push(b'}');
        }
    }
}

/// Append the shortest decimal form of `n`.
pub(crate) fn write_u64(mut n: u64, out: &mut Vec<u8>) {
    let mut buf = [0u8; 20];
    let mut len = 0usize;
    loop {
        if let Some(slot) = buf.get_mut(len) {
            // n % 10 < 10, so the cast is lossless.
            *slot = b'0'.wrapping_add((n % 10) as u8);
        }
        len = len.saturating_add(1);
        n /= 10;
        if n == 0 {
            break;
        }
    }
    for &c in buf.iter().take(len).rev() {
        out.push(c);
    }
}

fn write_string(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for &c in s.as_bytes() {
        if c == b'"' || c == b'\\' {
            out.push(b'\\');
        }
        out.push(c);
    }
    out.push(b'"');
}

/// Parse `input` as a payload: Shipside JSON (`E_PARSE`) that equals its own
/// canonical form byte for byte (`E_NONCANONICAL`).
pub fn parse_canonical(input: &[u8]) -> Result<Value, crate::Error> {
    let v = parse(input).map_err(|_| crate::Error::Parse)?;
    if canonicalize(&v) != input {
        return Err(crate::Error::NonCanonical);
    }
    Ok(v)
}
