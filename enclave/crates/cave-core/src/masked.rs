//! An item as Cloud edits it (K4a, K4b). Outside the enclave every value that is not on the visible list is a mask that
//! names its place in the stored payload; `itemWrite` takes the edited item back and puts the stored values where their
//! masks stand.
//!
//! - The list is an allow list by place: a payload key the enclave does not know comes out masked.
//! - A mask only resolves against the row it came from, and only as the exact text the enclave writes for that place.
//! - It may stand only in a masked place, and only once. In a visible one the overview would hand the value out.
//! - A value returns to the kind of place it had, in a field of the same type that is no less guarded: elsewhere devices
//!   could show it in clear and `secretFetch` stop scrubbing it. The one move an edit needs is a password or text into a
//!   password's place (a replaced password goes into the history, a restored one comes back).
//! - A refusal depends on what was sent, on the row and on what the overview shows of it, never on a hidden value: it is
//!   answered without a log entry.

use std::collections::HashSet;

use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::error::{Result, VaultError};
use crate::item::{is_password_field, ItemRow, Plain};
use crate::keys;

const MASK: &str = "aside-masked:";
const OTP: &str = "otpauth://";
/// Largest payload `itemWrite` writes, as JSON text (`check_item`).
const MAX_PAYLOAD: usize = 256 * 1024;
/// Largest text of one item's masks. A mask repeats every key above its value, so many small values under long keys
/// would otherwise grow without bound, and running out of memory stops every user (E5).
pub const MAX_MASKS: usize = 1024 * 1024;
/// The same bound for all items of one overview.
pub const MAX_OVERVIEW_MASKS: usize = 16 * 1024 * 1024;
/// A shorter "card number" is not one, and four digits would be half of it or more.
const MIN_CARD_DIGITS: usize = 8;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Step<'a> {
    Key(&'a str),
    Index(usize),
}
use Step::{Index as I, Key as K};

const MAINTENANCE: &str = "aside-account-maintenance";
const MAINTENANCE_META: &str = "account-maintenance-meta";
/// The section that holds the fields an agent added.
const AGENT_FIELDS: &str = "agent-fields";

/// What names a part of an item, wherever the payload has parts.
fn is_name(key: &str) -> bool {
    matches!(key, "id" | "label" | "name" | "designation" | "fieldType" | "guarded" | "type")
}

/// The visible list (K4a). `root` is the item the path leads into: a login field's value and the maintenance fields
/// depend on what stands next to them.
fn visible(root: &Value, path: &[Step]) -> bool {
    match path {
        [K("title" | "subtitle" | "category" | "state" | "favorite" | "reprompt" | "loginType" | "oauthProvider" | "oauthAccountHint" | "createdAt" | "updatedAt")] => true,
        [K("tags"), I(_)] => true,
        [K("urls"), I(_), K("label" | "url" | "primary" | "matchStrategy")] => true,
        [K("importProvenance"), K("createdAt" | "updatedAt" | "importedAt")] => true,
        [K("itemPurpose"), K("type")] => true,
        [K("passwordHistory"), I(_), K("lastUsedDate")] => true,
        [K("passkeys"), I(_), K("rpId" | "credentialId" | "userName")] => true,
        // The overview's `username` returns the field with that designation, whatever its type.
        [K("loginFields"), I(i), K("value")] => {
            let field = &root["loginFields"][*i];
            field["designation"] == "username" || !is_password_field(field)
        }
        [K("sections"), I(_), K("fields"), I(_), K("value"), K("type")] => true,
        [K("sections"), I(s), K("fields"), I(f), K("value"), K(key)] => {
            let section = &root["sections"][*s];
            let id = &section["fields"][*f]["id"];
            section["id"] == MAINTENANCE
                && ((id == MAINTENANCE_META && *key == "string") || (id == "change-password-url" && *key == "url"))
        }
        [K("loginFields" | "sections" | "passwordHistory" | "passkeys" | "attachments" | "conflicts"), I(_), K(key)] => is_name(key),
        [K("sections"), I(_), K("fields"), I(_), K(key)] => is_name(key),
        _ => false,
    }
}

/// The section field a path leads into.
fn section_field<'a>(root: &'a Value, path: &[Step]) -> Option<&'a Value> {
    match path {
        [K("sections"), I(s), K("fields"), I(f), ..] => Some(&root["sections"][*s]["fields"][*f]),
        _ => None,
    }
}

/// Whether `to` in the edited item reads like `from` in the stored one to whatever shows, fills or scrubs it: the same
/// keys, and in a field of the same type that is no less guarded. Positions in a list may differ, since an edit adds
/// and removes entries.
fn same_kind(item: &Value, to: &[Step], stored: &Value, from: &[Step]) -> bool {
    let same_keys = to.len() == from.len() && to.iter().zip(from).all(|steps| matches!(steps, (I(_), I(_))) || steps.0 == steps.1);
    let same_field = match (section_field(item, to), section_field(stored, from), to, from) {
        (Some(to), Some(from), ..) => {
            to["value"]["type"] == from["value"]["type"] && (to["guarded"] == true || to["guarded"] == from["guarded"])
        }
        (_, _, [K("loginFields"), I(to), ..], [K("loginFields"), I(from), ..]) => {
            let (to, from) = (&item["loginFields"][*to], &stored["loginFields"][*from]);
            to["designation"] == from["designation"] && to["fieldType"] == from["fieldType"]
        }
        // A passkey signs with its own key: another one's would lock the user out of both sites.
        (_, _, [K("passkeys"), I(to), ..], [K("passkeys"), I(from), ..]) => {
            item["passkeys"][*to]["credentialId"] == stored["passkeys"][*from]["credentialId"]
        }
        _ => true,
    };
    same_keys && same_field
}

/// A password's place: an earlier one, or a login's.
fn takes_password(item: &Value, path: &[Step]) -> bool {
    match path {
        [K("passwordHistory"), I(_), K("password")] => true,
        [K("loginFields"), I(i), K("value")] => is_password(&item["loginFields"][*i]),
        _ => false,
    }
}

/// A saved password or text. `reveal` gives each of them out, so none becomes readable by moving: a text field's value
/// under any other key than its type's is one it does not give out.
fn is_text(stored: &Value, path: &[Step]) -> bool {
    match path {
        [K("loginFields"), I(_), K("value")] | [K("passwordHistory"), I(_), K("password")] => true,
        [K("sections"), I(_), K("fields"), I(_), K("value"), K(key @ ("string" | "concealed"))] => {
            section_field(stored, path).is_some_and(|field| field["value"]["type"] == *key)
        }
        _ => false,
    }
}

fn pointer(path: &[Step]) -> String {
    let mut out = String::new();
    for step in path {
        out.push('/');
        match step {
            I(i) => out.push_str(&i.to_string()),
            K(key) => out.push_str(&key.replace('~', "~0").replace('/', "~1")),
        }
    }
    out
}

/// The last four digits of a card number.
fn last_four(number: &str) -> Option<String> {
    let digits: String = number.chars().filter(char::is_ascii_digit).collect();
    (digits.len() >= MIN_CARD_DIGITS).then(|| digits[digits.len() - 4..].to_string())
}

/// The mask of a value at `path`. `None` for null and "", which stay as they are, and for lists and objects.
fn mask_of(path: &[Step], value: &Value) -> Option<String> {
    let place = match value {
        Value::Null | Value::Array(_) | Value::Object(_) => return None,
        Value::String(s) if s.is_empty() => return None,
        _ => pointer(path),
    };
    let text = value.as_str().unwrap_or("");
    if text.starts_with(OTP) {
        return Some(format!("{OTP}{MASK}{place}"));
    }
    let card = matches!(path, [K("sections"), I(_), K("fields"), I(_), K("value"), K("creditCardNumber")]);
    Some(match last_four(text).filter(|_| card) {
        Some(digits) => format!("{MASK}{place}#{digits}"),
        None => format!("{MASK}{place}"),
    })
}

fn is_mask(text: &str) -> bool {
    text.strip_prefix(OTP).unwrap_or(text).starts_with(MASK)
}

/// The payload with every value that is not visible masked, at the leaves, so keys and shape stay. `None` when its
/// masks would take more than `budget`, which they are taken from.
pub fn mask_item(payload: &Value, budget: &mut usize) -> Option<Value> {
    fn walk<'a>(root: &'a Value, v: &'a Value, path: &mut Vec<Step<'a>>, left: &mut usize) -> Option<Value> {
        Some(match v {
            Value::Array(list) => {
                let mut out = Vec::with_capacity(list.len());
                for (i, v) in list.iter().enumerate() {
                    path.push(I(i));
                    out.push(walk(root, v, path, left)?);
                    path.pop();
                }
                Value::Array(out)
            }
            Value::Object(map) => {
                let mut out = Map::new();
                for (key, v) in map {
                    path.push(K(key));
                    out.insert(key.clone(), walk(root, v, path, left)?);
                    path.pop();
                }
                Value::Object(out)
            }
            leaf if visible(root, path) => leaf.clone(),
            leaf => match mask_of(path, leaf) {
                Some(mask) => {
                    *left = left.checked_sub(mask.len())?;
                    Value::String(mask)
                }
                None => leaf.clone(),
            },
        })
    }
    let mut left = MAX_MASKS.min(*budget);
    let before = left;
    let out = walk(payload, payload, &mut Vec::new(), &mut left)?;
    *budget -= before - left;
    Some(out)
}

/// The stored value a mask stands for, with its place. The mask must be, to the letter, the one the enclave wrote for
/// that place in this payload.
fn resolve<'a>(stored: &'a Value, mask: &str) -> Option<(Vec<Step<'a>>, &'a Value)> {
    fn find<'a>(stored: &'a Value, pointer: &str) -> Option<(Vec<Step<'a>>, &'a Value)> {
        let mut at = stored;
        let mut path = Vec::new();
        for token in pointer.strip_prefix('/')?.split('/') {
            let (step, next) = match at {
                Value::Array(list) => {
                    let i: usize = token.parse().ok()?;
                    (I(i), list.get(i)?)
                }
                Value::Object(map) => {
                    let (key, v) = map.get_key_value(&token.replace("~1", "/").replace("~0", "~"))?;
                    (K(key), v)
                }
                _ => return None,
            };
            path.push(step);
            at = next;
        }
        Some((path, at))
    }
    let place = mask.strip_prefix(OTP).unwrap_or(mask).strip_prefix(MASK)?;
    let (path, value) = find(stored, place).or_else(|| find(stored, place.rsplit_once('#')?.0))?;
    (!visible(stored, &path) && mask_of(&path, value).as_deref() == Some(mask)).then_some((path, value))
}

/// Every mask in an item, with its place.
fn each_mask<'a>(v: &'a Value, path: &mut Vec<Step<'a>>, visit: &mut impl FnMut(&[Step], &'a str) -> Result<()>) -> Result<()> {
    match v {
        Value::Array(list) => {
            for (i, v) in list.iter().enumerate() {
                path.push(I(i));
                each_mask(v, path, visit)?;
                path.pop();
            }
        }
        Value::Object(map) => {
            for (key, v) in map {
                path.push(K(key));
                each_mask(v, path, visit)?;
                path.pop();
            }
        }
        Value::String(text) if is_mask(text) => visit(path, text)?,
        _ => {}
    }
    Ok(())
}

/// What an item must be before anything saved is read: no mask in a visible place, none twice, none at all in a new item
/// (without `row`), and no larger than `MAX_PAYLOAD` however long the hidden values are. Each of them is restored once
/// at most, so the result is no larger than the item as sent and the row's ciphertext together. The caller has both.
pub fn check_item(item: &Value, row: Option<&ItemRow>) -> Result<()> {
    if !item.is_object() {
        return Err(VaultError::invalid("item must be an object"));
    }
    let mut seen = HashSet::new();
    each_mask(item, &mut Vec::new(), &mut |path, mask| {
        if visible(item, path) {
            return Err(VaultError::invalid("masked value in a visible field"));
        }
        if row.is_none() {
            return Err(VaultError::invalid("a new item cannot hold a masked value"));
        }
        if !seen.insert(mask) {
            return Err(VaultError::invalid("masked value in two places"));
        }
        Ok(())
    })?;
    let base64 = row.map_or(0, |row| row.encrypted_data.len());
    if payload_text(item)?.len() + base64 / 4 * 3 > MAX_PAYLOAD {
        return Err(VaultError::invalid("item is too large"));
    }
    Ok(())
}

/// The JSON text of a payload.
pub fn payload_text(payload: &Value) -> Result<Zeroizing<Vec<u8>>> {
    serde_json::to_vec(payload).map(Zeroizing::new).map_err(|_| VaultError::internal("serialize"))
}

/// The item (`check_item`) with the stored values back in place of their masks. `stored` is the payload the masks came
/// from. Everything else is kept as sent, unknown fields and key order included.
pub fn unmask_item(item: &Value, stored: &Value) -> Result<Plain> {
    // Every mask is checked before the first secret is copied.
    each_mask(item, &mut Vec::new(), &mut |path, mask| {
        let (from, value) = resolve(stored, mask).ok_or_else(|| VaultError::invalid("masked value does not match the saved item"))?;
        let otp = value.as_str().is_some_and(|s| s.starts_with(OTP));
        if same_kind(item, path, stored, &from) || (!otp && takes_password(item, path) && is_text(stored, &from)) {
            Ok(())
        } else {
            Err(VaultError::invalid("masked value cannot move to this field"))
        }
    })?;
    fn build(v: &Value, stored: &Value) -> Value {
        match v {
            Value::Array(list) => Value::Array(list.iter().map(|v| build(v, stored)).collect()),
            Value::Object(map) => Value::Object(map.iter().map(|(key, v)| (key.clone(), build(v, stored))).collect()),
            Value::String(text) if is_mask(text) => resolve(stored, text).map_or(Value::Null, |(_, value)| value.clone()),
            _ => v.clone(),
        }
    }
    Ok(Plain::new(build(item, stored)))
}

/// `ifSame`: whether the password the caller sent is the one saved, so that `other` is written instead of `item`. The
/// caller can tell which was written: their ciphertexts differ in length. So it answers for a login's password only,
/// which the same caller may `reveal`. `mask` names that password, `item` replaces it with `value`, and `other` is the
/// same edit with the saved one left in place. A value that `reveal` never gives out cannot be moved there first and
/// asked about then (`is_text`).
pub fn is_saved_password(stored: &Value, mask: &str, value: &str, item: &Value, other: &Value) -> Result<bool> {
    let (path, saved) = resolve(stored, mask).ok_or_else(|| VaultError::invalid("ifSame.mask does not match the saved item"))?;
    let password = list(&stored["loginFields"]).iter().position(is_password);
    if !matches!(path[..], [K("loginFields"), I(i), K("value")] if Some(i) == password) {
        return Err(VaultError::invalid("ifSame.mask must be the login's password"));
    }
    if !same_edit(item, other, value, mask) {
        return Err(VaultError::invalid("ifSame.item may differ from item only in the password"));
    }
    let saved = saved.as_str().map(|s| keys::sha256(s.as_bytes()));
    Ok(saved.is_some_and(|saved| keys::ct_eq(&saved, &keys::sha256(value.as_bytes()))))
}

fn list(v: &Value) -> &[Value] {
    v.as_array().map_or(&[], Vec::as_slice)
}

fn is_password(field: &Value) -> bool {
    field["designation"] == "password"
}

/// The two objects hold the same, but for the members `except` decides on.
fn same_but(a: &Value, b: &Value, except: impl Fn(&str, &Value, &Value) -> Option<bool>) -> bool {
    let (Some(x), Some(y)) = (a.as_object(), b.as_object()) else { return a == b };
    x.keys().chain(y.keys()).all(|key| except(key, &a[key], &b[key]).unwrap_or_else(|| x.get(key) == y.get(key)))
}

fn same_each(a: &Value, b: &Value, same: impl Fn(&Value, &Value) -> bool) -> bool {
    let (Some(x), Some(y)) = (a.as_array(), b.as_array()) else { return a == b };
    x.len() == y.len() && x.iter().zip(y).all(|(a, b)| same(a, b))
}

/// One edit, once with the new password and once with the saved one. Aside's edit code then differs in the history
/// (a replaced password goes there), in the note on which password came before, and in what it makes up anew each time
/// it builds the item: the ids of the fields it adds and the secrets it generates for them.
fn same_edit(item: &Value, other: &Value, value: &str, mask: &str) -> bool {
    let passwords = |item: &Value| list(&item["loginFields"]).iter().filter(|field| is_password(field)).count();
    let login_field = |a: &Value, b: &Value| {
        same_but(a, b, |key, x, y| (key == "value" && is_password(a)).then(|| x == value && y == mask))
    };
    let section = |a: &Value, b: &Value| match a["id"].as_str() {
        Some(MAINTENANCE) => {
            fn kept(section: &Value) -> impl Iterator<Item = &Value> {
                list(&section["fields"]).iter().filter(|field| field["id"] != MAINTENANCE_META)
            }
            b["id"] == MAINTENANCE && kept(a).eq(kept(b))
        }
        Some(AGENT_FIELDS) => same_but(a, b, |key, x, y| (key == "fields").then(|| same_each(x, y, same_agent_field))),
        _ => a == b,
    };
    passwords(item) == 1
        && same_but(item, other, |key, a, b| match key {
            "loginFields" => Some(same_each(a, b, login_field)),
            "passwordHistory" => Some(true),
            "sections" => Some(same_each(a, b, section)),
            _ => None,
        })
}

fn same_agent_field(a: &Value, b: &Value) -> bool {
    let made_up = |v: &Value| v["concealed"].as_str().is_some_and(|text| !is_mask(text));
    same_but(a, b, |key, x, y| match key {
        "id" => Some(true),
        "value" if made_up(x) && made_up(y) => Some(same_but(x, y, |key, _, _| (key == "concealed").then_some(true))),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn mask(payload: &Value) -> Value {
        mask_item(payload, &mut { MAX_OVERVIEW_MASKS }).unwrap()
    }

    /// Every leaf of a payload, under whatever key, that the visible list does not name.
    #[test]
    fn default_deny_at_every_depth() {
        let secret = "s3cret";
        let payload = json!({
            "title": "T", "subtitle": "S", "tags": ["a", {"id": secret}], "future": secret, "futureId": {"id": secret, "name": [secret]},
            "titles": secret, "urls": [{"label": "l", "url": "https://a.example", "primary": true, "token": secret}, secret],
            "loginFields": [{"id": "p", "name": "n", "fieldType": "P", "value": secret, "hint": secret}, {"value": {"id": secret}, "id": "x"}],
            "sections": [{"id": "s", "label": "L", "note": secret, "fields": [
                {"id": "f", "label": "F", "guarded": true, "placeholder": secret, "multiline": true,
                 "value": {"type": "address", "address": {"street": secret, "type": secret}, "date": 7, "boolean": false}}]}],
            "passwordHistory": [{"password": secret, "lastUsedDate": 1, "site": secret}],
            "passkeys": [{"credentialId": "c", "rpId": "r", "userName": "u", "rpName": secret, "userHandle": secret, "keyValue": secret, "counter": 5}],
            "attachments": [{"id": "a", "fileName": secret}], "conflicts": [{"id": "c", "field": secret, "value": secret, "updatedAt": 3}],
            "itemPurpose": {"type": "t", "provider": secret}, "importProvenance": {"accountId": secret, "createdAt": 1, "updatedAt": 2, "importedAt": 3},
            "notes": secret, "createdAt": 1, "updatedAt": {"id": secret}, "empty": "", "none": null, "list": [], "a/b~c": secret,
        });
        let masked = mask(&payload);
        let text = masked.to_string();
        assert!(!text.contains(secret), "{text}");
        assert_eq!(masked["a/b~c"], "aside-masked:/a~1b~0c");
        assert_eq!(masked["futureId"]["name"][0], "aside-masked:/futureId/name/0");
        assert_eq!(masked["sections"][0]["fields"][0]["value"]["date"], "aside-masked:/sections/0/fields/0/value/date");
        assert_eq!(masked["sections"][0]["fields"][0]["value"]["boolean"], "aside-masked:/sections/0/fields/0/value/boolean");
        assert_eq!(masked["sections"][0]["fields"][0]["multiline"], "aside-masked:/sections/0/fields/0/multiline");
        assert_eq!((&masked["empty"], &masked["none"], &masked["list"]), (&json!(""), &Value::Null, &json!([])));
        for (shown, want) in [("/title", json!("T")), ("/tags/0", json!("a")), ("/urls/0/url", json!("https://a.example")), ("/urls/0/primary", json!(true)),
            ("/loginFields/0/fieldType", json!("P")), ("/sections/0/fields/0/guarded", json!(true)), ("/sections/0/fields/0/value/type", json!("address")),
            ("/passwordHistory/0/lastUsedDate", json!(1)), ("/passkeys/0/userName", json!("u")), ("/attachments/0/id", json!("a")),
            ("/itemPurpose/type", json!("t")), ("/importProvenance/importedAt", json!(3)), ("/createdAt", json!(1))]
        {
            assert_eq!(masked.pointer(shown), Some(&want), "{shown}");
        }
        // Untouched, it comes back as it was, key order and value types included.
        assert_eq!(unmask_item(&masked, &payload).unwrap().to_string(), payload.to_string());
    }

    #[test]
    fn login_values_and_the_maintenance_section() {
        let section = |id: &str| json!({"id": id, "fields": [
            {"id": "account-maintenance-meta", "value": {"type": "string", "string": "{}", "concealed": "x"}},
            {"id": "change-password-url", "value": {"type": "url", "url": "https://a.example/pw", "string": "x"}},
            {"id": "pending-password", "value": {"type": "concealed", "concealed": "x"}}]});
        let m = mask(&json!({"loginFields": [
            {"value": "alice", "designation": "username", "fieldType": "text"}, {"value": "seen by username", "designation": "username", "fieldType": "password"},
            {"value": "x", "designation": "password", "fieldType": "text"}, {"value": "x", "fieldType": "password"}, {"value": "alice@a.example", "fieldType": "email"}],
            "sections": [section(MAINTENANCE), section("other")]}));
        let shown = |p: &str| !is_mask(m.pointer(p).unwrap().as_str().unwrap());
        assert_eq!((0..5).map(|i| shown(&format!("/loginFields/{i}/value"))).collect::<Vec<_>>(), [true, true, false, false, true]);
        for (field, key, want) in [(0, "string", true), (0, "concealed", false), (1, "url", true), (1, "string", false), (2, "concealed", false)] {
            assert_eq!(shown(&format!("/sections/0/fields/{field}/value/{key}")), want, "{field}.{key}");
            assert!(!shown(&format!("/sections/1/fields/{field}/value/{key}")));
        }
    }

    #[test]
    fn mask_variants() {
        let field = |key: &str, v: Value| json!({"sections": [{"fields": [{"value": {"type": key, key: v}}]}]});
        let value = |key: &str, v: Value| mask(&field(key, v))["sections"][0]["fields"][0]["value"][key].clone();
        assert_eq!(value("totp", json!("otpauth://totp/x?secret=A")), "otpauth://aside-masked:/sections/0/fields/0/value/totp");
        assert_eq!(value("concealed", json!("otpauth://totp/x")), "otpauth://aside-masked:/sections/0/fields/0/value/concealed");
        assert_eq!(value("creditCardNumber", json!("4242 4242-4242 1234")), "aside-masked:/sections/0/fields/0/value/creditCardNumber#1234");
        // Not a card number: nothing of it is shown.
        for odd in [json!("1234567"), json!("0000"), json!(4_242_424_242_421_234_u64), json!("no digits")] {
            assert_eq!(value("creditCardNumber", odd), "aside-masked:/sections/0/fields/0/value/creditCardNumber");
        }
        assert_eq!(mask(&json!({"creditCardNumber": "4242424242421234"}))["creditCardNumber"], "aside-masked:/creditCardNumber");
    }

    /// Only the text the enclave wrote for a place resolves, and only for a masked one.
    #[test]
    fn masks_resolve_to_the_letter() {
        let stored = json!({"title": "T", "notes": "n", "list": ["a", "b"], "": {"": "e"}, "x#1234": "k", "future": {"otp": "otpauth://totp/x"},
            "sections": [{"fields": [{"value": {"creditCardNumber": "4242424242421234"}}]}]});
        let at = |m: &str| resolve(&stored, m).map(|(_, v)| v.clone());
        assert_eq!(at("aside-masked:/notes"), Some(json!("n")));
        assert_eq!(at("aside-masked:/list/1"), Some(json!("b")));
        assert_eq!(at("aside-masked://"), Some(json!("e")));
        assert_eq!(at("aside-masked:/x#1234"), Some(json!("k")));
        assert_eq!(at("otpauth://aside-masked:/future/otp"), Some(json!("otpauth://totp/x")));
        assert_eq!(at("aside-masked:/sections/0/fields/0/value/creditCardNumber#1234"), Some(json!("4242424242421234")));
        for bad in ["aside-masked:", "aside-masked:notes", "aside-masked:/title", "aside-masked:/list", "aside-masked:/list/2", "aside-masked:/list/01",
            "aside-masked:/list/+1", "aside-masked:/list/-1", "aside-masked:/list/99999999999999999999999", "aside-masked:/notes/0", "aside-masked:/notes#1234",
            "aside-masked:/notes/", "otpauth://aside-masked:/notes", "aside-masked:/future/otp", "aside-masked:/x~01", "aside-masked:/~2",
            "aside-masked:/sections/0/fields/0/value/creditCardNumber", "aside-masked:/sections/0/fields/0/value/creditCardNumber#1235", "notes"]
        {
            assert_eq!(at(bad), None, "{bad}");
        }
    }

    #[test]
    fn masks_are_bounded() {
        // A long key over many small values: the masks would be gigabytes.
        let wide = json!({"k".repeat(100_000): vec![1; 50_000]});
        let mut budget = MAX_OVERVIEW_MASKS;
        assert!(mask_item(&wide, &mut budget).is_none());
        assert_eq!(budget, MAX_OVERVIEW_MASKS);
        assert!(mask_item(&json!({"notes": "n"}), &mut 5).is_none());
    }

    /// The size answer is about what the caller has: the item it sends and the row's ciphertext.
    #[test]
    fn size_is_checked_without_the_hidden_values() {
        let row = |bytes: usize| ItemRow::from_value(&json!({"itemId": "i", "vaultId": "v", "category": "001", "encryptedPayload": "A".repeat(bytes)})).unwrap();
        let notes = |n: usize| json!({"notes": "n".repeat(n)});
        let empty = notes(0).to_string().len();
        for stored in [0, 4_000, 300_000] {
            let room = MAX_PAYLOAD - empty - stored / 4 * 3;
            assert!(check_item(&notes(room), Some(&row(stored))).is_ok());
            assert_eq!(check_item(&notes(room + 1), Some(&row(stored))).unwrap_err().message, "item is too large");
        }
        assert!(check_item(&notes(MAX_PAYLOAD - empty), None).is_ok());
        assert_eq!(check_item(&notes(MAX_PAYLOAD - empty + 1), None).unwrap_err().message, "item is too large");
        // A mask used again would multiply a value whose length only the enclave knows.
        let twice = json!({"notes": "aside-masked:/notes", "passwordHistory": [{"password": "aside-masked:/notes"}]});
        assert_eq!(check_item(&twice, Some(&row(0))).unwrap_err().message, "masked value in two places");
    }
}
