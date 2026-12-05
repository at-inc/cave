//! Grouped primitive vectors: `json.json`, `encodings.json`, `merkle.json`,
//! `artifacts.json` and `nitro.json`.

use shipside_verify::primitives::json::{canonicalize, parse, Value};
use shipside_verify::primitives::{base64_encode, hex_encode};

use crate::bundles::{artifact_bytes, nitro_custom, statement_doc};
use crate::*;

fn group(description: &str, vectors: Vec<Value>) -> Vec<u8> {
    pretty(&obj(vec![("description", s(description)), ("vectors", arr(vectors))]))
}

// ---------------------------------------------------------------------------
// json.json

fn json_cases() -> Vec<(&'static str, Vec<u8>)> {
    let mut c: Vec<(&'static str, Vec<u8>)> = vec![
        ("empty-object", b"{}".to_vec()),
        ("simple-canonical", br#"{"a":1,"b":[true,false],"c":"x"}"#.to_vec()),
        ("key-order-unsorted", br#"{"b":1,"a":2}"#.to_vec()),
        ("key-order-by-bytes", br#"{"a":1,"_":2,"B":3,"aa":4,"":5}"#.to_vec()),
        ("key-order-escapes", br#"{"\\":1,"\"":2}"#.to_vec()),
        ("whitespace-around", b" \t\r\n{}\n \t".to_vec()),
        ("whitespace-between-tokens", b"{ \"a\" :\t[ 1 ,\r\n2 ] }".to_vec()),
        ("whitespace-form-feed", b"{}\x0c".to_vec()),
        ("whitespace-vertical-tab", b"{\x0b}".to_vec()),
        ("whitespace-nbsp", b"{\xc2\xa0}".to_vec()),
        ("bom", b"\xef\xbb\xbf{}".to_vec()),
        ("empty-input", b"".to_vec()),
        ("only-whitespace", b"  ".to_vec()),
        ("top-level-array", b"[]".to_vec()),
        ("top-level-string", b"\"a\"".to_vec()),
        ("top-level-number", b"1".to_vec()),
        ("two-top-level-values", b"{}{}".to_vec()),
        ("trailing-garbage", b"{}x".to_vec()),
        ("trailing-comma-object", br#"{"a":1,}"#.to_vec()),
        ("trailing-comma-array", br#"{"a":[1,]}"#.to_vec()),
        ("missing-colon", br#"{"a" 1}"#.to_vec()),
        ("unterminated-object", br#"{"a":1"#.to_vec()),
        ("unterminated-string", br#"{"a":"x}"#.to_vec()),
        ("key-not-string", br#"{a:1}"#.to_vec()),
        ("single-quotes", br#"{'a':1}"#.to_vec()),
        ("duplicate-key", br#"{"a":1,"a":2}"#.to_vec()),
        ("duplicate-key-same-value", br#"{"a":1,"a":1}"#.to_vec()),
        ("duplicate-key-nested", br#"{"x":{"a":1,"b":2,"a":3}}"#.to_vec()),
        ("duplicate-key-after-escape", br#"{"\\":1,"\\":2}"#.to_vec()),
        ("same-key-different-objects", br#"{"x":{"a":1},"y":{"a":1}}"#.to_vec()),
        ("null-value", br#"{"a":null}"#.to_vec()),
        ("null-in-array", br#"{"a":[null]}"#.to_vec()),
        ("true-false", br#"{"f":false,"t":true}"#.to_vec()),
        ("true-capitalized", br#"{"t":True}"#.to_vec()),
        ("true-truncated", br#"{"t":tru}"#.to_vec()),
        ("zero", br#"{"n":0}"#.to_vec()),
        ("negative", br#"{"n":-1}"#.to_vec()),
        ("negative-zero", br#"{"n":-0}"#.to_vec()),
        ("plus-sign", br#"{"n":+1}"#.to_vec()),
        ("leading-zero", br#"{"n":01}"#.to_vec()),
        ("double-zero", br#"{"n":00}"#.to_vec()),
        ("fraction", br#"{"n":1.0}"#.to_vec()),
        ("fraction-zero", br#"{"n":0.5}"#.to_vec()),
        ("exponent", br#"{"n":1e5}"#.to_vec()),
        ("exponent-upper", br#"{"n":1E5}"#.to_vec()),
        ("max-integer", br#"{"n":9007199254740991}"#.to_vec()),
        ("max-integer-plus-one", br#"{"n":9007199254740992}"#.to_vec()),
        ("integer-u64-overflow", br#"{"n":18446744073709551616}"#.to_vec()),
        ("integer-very-long", format!("{{\"n\":{}}}", "9".repeat(400)).into_bytes()),
        ("hex-number", br#"{"n":0x10}"#.to_vec()),
        ("string-empty", br#"{"s":""}"#.to_vec()),
        ("string-printable-ascii", {
            let mut v = b"{\"s\":\"".to_vec();
            for c in 0x20u8..=0x7e {
                if c == b'"' || c == b'\\' {
                    v.push(b'\\');
                }
                v.push(c);
            }
            v.extend_from_slice(b"\"}");
            v
        }),
        ("escape-quote", br#"{"s":"a\"b"}"#.to_vec()),
        ("escape-backslash", br#"{"s":"a\\b"}"#.to_vec()),
        ("escape-slash", br#"{"s":"a\/b"}"#.to_vec()),
        ("escape-n", br#"{"s":"a\nb"}"#.to_vec()),
        ("escape-r", br#"{"s":"a\rb"}"#.to_vec()),
        ("escape-t", br#"{"s":"a\tb"}"#.to_vec()),
        ("escape-b", br#"{"s":"a\bb"}"#.to_vec()),
        ("escape-f", br#"{"s":"a\fb"}"#.to_vec()),
        ("escape-u-ascii", br#"{"s":"\u0041"}"#.to_vec()),
        ("escape-u-quote", br#"{"s":"\u0022"}"#.to_vec()),
        ("escape-single-quote", br#"{"s":"\'"}"#.to_vec()),
        ("escape-x", br#"{"s":"\x41"}"#.to_vec()),
        ("escape-at-end", b"{\"s\":\"\\".to_vec()),
        ("escape-in-key", br#"{"\n":1}"#.to_vec()),
        ("raw-nul-in-string", b"{\"s\":\"a\x00b\"}".to_vec()),
        ("raw-tab-in-string", b"{\"s\":\"a\tb\"}".to_vec()),
        ("raw-newline-in-string", b"{\"s\":\"a\nb\"}".to_vec()),
        ("raw-0x1f-in-string", b"{\"s\":\"\x1f\"}".to_vec()),
        ("raw-del-in-string", b"{\"s\":\"\x7f\"}".to_vec()),
        ("raw-0x80-in-string", b"{\"s\":\"\x80\"}".to_vec()),
        ("raw-utf8-in-string", b"{\"s\":\"caf\xc3\xa9\"}".to_vec()),
        ("raw-bidi-override-in-string", b"{\"s\":\"\xe2\x80\xae\"}".to_vec()),
        ("raw-0xff-in-string", b"{\"s\":\"\xff\"}".to_vec()),
        ("raw-utf8-in-key", b"{\"\xc3\xa9\":1}".to_vec()),
        ("control-outside-string", b"{\x00}".to_vec()),
        ("nested-canonical", br#"{"a":{"b":{"c":[1,{"d":[]}]}}}"#.to_vec()),
        ("array-of-mixed", br#"{"a":[0,"",true,{},[]]}"#.to_vec()),
    ];
    // Depth: the top-level object is depth 1.
    let nest_arrays = |depth: usize| {
        let inner = depth - 1;
        let mut v = b"{\"a\":".to_vec();
        v.extend(std::iter::repeat_n(b'[', inner));
        v.extend(std::iter::repeat_n(b']', inner));
        v.push(b'}');
        v
    };
    let nest_objects = |depth: usize| {
        let mut v = Vec::new();
        for _ in 0..depth - 1 {
            v.extend_from_slice(b"{\"a\":");
        }
        v.extend_from_slice(b"{}");
        v.extend(std::iter::repeat_n(b'}', depth - 1));
        v
    };
    c.push(("depth-32-arrays", nest_arrays(32)));
    c.push(("depth-33-arrays", nest_arrays(33)));
    c.push(("depth-32-objects", nest_objects(32)));
    c.push(("depth-33-objects", nest_objects(33)));
    c.push(("depth-1000-arrays", nest_arrays(1000)));
    c
}

/// Cases the author expects to be valid and canonical.
const JSON_CANONICAL: &[&str] = &[
    "empty-object",
    "simple-canonical",
    "true-false",
    "zero",
    "max-integer",
    "string-empty",
    "string-printable-ascii",
    "escape-quote",
    "escape-backslash",
    "nested-canonical",
    "array-of-mixed",
    "same-key-different-objects",
    "depth-32-arrays",
    "depth-32-objects",
];
/// Cases the author expects to be valid but not canonical.
const JSON_NONCANONICAL: &[&str] = &[
    "key-order-unsorted",
    "key-order-by-bytes",
    "key-order-escapes",
    "whitespace-around",
    "whitespace-between-tokens",
];

fn json_vectors() -> Vec<u8> {
    let vectors = json_cases()
        .into_iter()
        .inspect(|(name, input)| {
            let expected =
                (JSON_CANONICAL.contains(name) || JSON_NONCANONICAL.contains(name), JSON_CANONICAL.contains(name));
            let actual = match parse(input) {
                Ok(v) => (true, canonicalize(&v) == *input),
                Err(_) => (false, false),
            };
            assert_eq!(expected, actual, "json case {name}");
        })
        .map(|(name, input)| match parse(&input) {
            Ok(v) => {
                let canon = canonicalize(&v);
                obj(vec![
                    ("name", s(name)),
                    ("input", s(&base64_encode(&input))),
                    ("valid", b(true)),
                    ("canonical", b(canon == input)),
                    ("canonicalForm", s(&base64_encode(&canon))),
                ])
            }
            Err(_) => obj(vec![
                ("name", s(name)),
                ("input", s(&base64_encode(&input))),
                ("valid", b(false)),
                ("canonical", b(false)),
            ]),
        })
        .collect();
    group(
        "Shipside JSON grammar (FORMAT.md 2). input: base64 of the document bytes. valid: is it Shipside JSON. canonical: does it equal its canonical form. canonicalForm (valid inputs only): base64 of the canonical form.",
        vectors,
    )
}

// ---------------------------------------------------------------------------
// encodings.json

fn encodings_vectors() -> Vec<u8> {
    use shipside_verify::primitives::{base64_decode, hex_decode, parse_der_signature_bytes, parse_timestamp};

    let b64 = |name: &str, input: &str| {
        let expected = ["empty", "one-byte", "two-bytes", "three-bytes", "alphabet", "hello"].contains(&name);
        assert_eq!(expected, base64_decode(input).is_some(), "base64 case {name}");
        let mut o = vec![("name", s(name)), ("input", s(&base64_encode(input.as_bytes())))];
        match base64_decode(input) {
            Some(d) => {
                o.push(("valid", b(true)));
                o.push(("decoded", s(&hex_encode(&d))));
            }
            None => o.push(("valid", b(false))),
        }
        obj(o)
    };
    let base64 = vec![
        b64("empty", ""),
        b64("one-byte", "AA=="),
        b64("two-bytes", "AAA="),
        b64("three-bytes", "AAAA"),
        b64("alphabet", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"),
        b64("missing-padding-2", "AA"),
        b64("missing-padding-1", "AAA"),
        b64("extra-padding", "AA==="),
        b64("padding-only", "===="),
        b64("padding-in-middle", "AA==AAAA"),
        b64("nonzero-trailing-bits-1", "AB=="),
        b64("nonzero-trailing-bits-2", "AAB="),
        b64("url-safe-alphabet", "-_8="),
        b64("space", "AA AA"),
        b64("trailing-newline", "AAAA\n"),
        b64("line-break", "AAAA\nAAAA"),
        b64("crlf", "AAAA\r\nAAAA"),
        b64("non-alphabet", "AA*A"),
        b64("length-5", "AAAAA"),
        b64("hello", "aGVsbG8="),
    ];

    let hx = |name: &str, input: &str| {
        assert_eq!(["empty", "lowercase"].contains(&name), hex_decode(input).is_some(), "hex case {name}");
        let mut o = vec![("name", s(name)), ("input", s(&base64_encode(input.as_bytes())))];
        match hex_decode(input) {
            Some(d) => {
                o.push(("valid", b(true)));
                o.push(("decoded", s(&hex_encode(&d))));
            }
            None => o.push(("valid", b(false))),
        }
        obj(o)
    };
    let hex = vec![
        hx("empty", ""),
        hx("lowercase", "00ff7a"),
        hx("uppercase", "00FF7A"),
        hx("mixed-case", "aB"),
        hx("odd-length", "abc"),
        hx("non-hex", "0g"),
        hx("prefix-0x", "0x00"),
        hx("space", "00 ff"),
    ];

    let tsv = |name: &str, input: &str| {
        // Expected Unix times computed independently of this crate.
        let expected = match name {
            "epoch" => Some(0),
            "max" => Some(253_402_300_799),
            "typical" => Some(1_795_564_800),
            "leap-day-2024" => Some(1_709_210_096),
            "leap-day-2000" => Some(951_782_400),
            "december-31" => Some(1_798_675_200),
            _ => None,
        };
        assert_eq!(expected, parse_timestamp(input), "timestamp case {name}");
        let mut o = vec![("name", s(name)), ("input", s(&base64_encode(input.as_bytes())))];
        match parse_timestamp(input) {
            Some(t) => {
                o.push(("valid", b(true)));
                o.push(("unix", n(t)));
            }
            None => o.push(("valid", b(false))),
        }
        obj(o)
    };
    let timestamp = vec![
        tsv("epoch", "1970-01-01T00:00:00Z"),
        tsv("max", "9999-12-31T23:59:59Z"),
        tsv("typical", "2026-11-25T00:00:00Z"),
        tsv("leap-day-2024", "2024-02-29T12:34:56Z"),
        tsv("leap-day-2000", "2000-02-29T00:00:00Z"),
        tsv("not-leap-2023", "2023-02-29T00:00:00Z"),
        tsv("not-leap-2100", "2100-02-29T00:00:00Z"),
        tsv("before-epoch", "1969-12-31T23:59:59Z"),
        tsv("month-00", "2026-00-10T00:00:00Z"),
        tsv("month-13", "2026-13-10T00:00:00Z"),
        tsv("day-00", "2026-01-00T00:00:00Z"),
        tsv("april-31", "2026-04-31T00:00:00Z"),
        tsv("december-31", "2026-12-31T00:00:00Z"),
        tsv("hour-24", "2026-01-01T24:00:00Z"),
        tsv("minute-60", "2026-01-01T00:60:00Z"),
        tsv("leap-second", "2016-12-31T23:59:60Z"),
        tsv("lowercase-t", "2026-01-01t00:00:00Z"),
        tsv("lowercase-z", "2026-01-01T00:00:00z"),
        tsv("space-separator", "2026-01-01 00:00:00Z"),
        tsv("no-zone", "2026-01-01T00:00:00"),
        tsv("offset-zone", "2026-01-01T00:00:00+00:00"),
        tsv("fractional-seconds", "2026-01-01T00:00:00.0Z"),
        tsv("five-digit-year", "10000-01-01T00:00:00Z"),
        tsv("short-month", "2026-1-01T00:00:00Z"),
        tsv("signed-digit", "2026-+1-01T00:00:00Z"),
    ];

    let key = tkey("cave-a");
    let digest = sha256(b"shipside-test/der-digest");
    let (r, sv) = key.sign(&digest);
    let (_, s_high) = key.sign_high_s(&digest);
    let order: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6,
        0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
    ];
    let mut order_minus_1 = order;
    order_minus_1[31] -= 1;
    let mut small = [0u8; 32];
    small[31] = 1;
    let mut high_bit = [0u8; 32];
    high_bit[0] = 0x80;
    let ri = der_int_bytes(&r);
    let si = der_int_bytes(&sv);
    let dv = |name: &str, bytes: Vec<u8>| {
        let expected = ["minimal", "high-s", "r-one-s-one", "r-n-minus-1", "r-high-bit-33-bytes"].contains(&name);
        assert_eq!(expected, parse_der_signature_bytes(&bytes).is_some(), "der case {name}");
        let mut o = vec![("name", s(name)), ("input", s(&base64_encode(&bytes)))];
        match parse_der_signature_bytes(&bytes) {
            Some(rs) => {
                o.push(("valid", b(true)));
                o.push(("r", s(&hex_encode(&rs[..32]))));
                o.push(("s", s(&hex_encode(&rs[32..]))));
            }
            None => o.push(("valid", b(false))),
        }
        obj(o)
    };
    let with_zero = |v: &[u8]| [vec![0u8], v.to_vec()].concat();
    let der_vectors = vec![
        dv("minimal", der(&r, &sv)),
        dv("high-s", der(&r, &s_high)),
        dv("r-one-s-one", der(&small, &small)),
        dv("r-n-minus-1", der(&order_minus_1, &sv)),
        dv("r-high-bit-33-bytes", der(&high_bit, &sv)),
        dv("r-equals-n", der(&order, &sv)),
        dv("s-equals-n", der(&r, &order)),
        dv("r-zero", der_raw(&[0], &si)),
        dv("s-zero", der_raw(&ri, &[0])),
        dv("r-empty", der_raw(&[], &si)),
        dv("r-negative", der_raw(&[0x80, 0x01], &si)),
        dv("r-high-bit-without-zero", der_raw(&high_bit, &si)),
        dv("r-nonminimal-leading-zero", der_raw(&with_zero(&[0x01]), &si)),
        dv("r-nonminimal-two-zeros", der_raw(&with_zero(&with_zero(&high_bit[..])), &si)),
        dv("r-34-bytes", der_raw(&[1u8; 34], &si)),
        dv("long-form-sequence-length", {
            let d = der(&r, &sv);
            [vec![0x30, 0x81], d[1..].to_vec()].concat()
        }),
        dv("long-form-integer-length", {
            let mut v = vec![0x30, 0, 0x02, 0x81, ri.len() as u8];
            v.extend_from_slice(&ri);
            v.push(0x02);
            v.push(si.len() as u8);
            v.extend_from_slice(&si);
            v[1] = (v.len() - 2) as u8;
            v
        }),
        dv("sequence-length-too-long", {
            let mut d = der(&r, &sv);
            d[1] += 1;
            d
        }),
        dv("sequence-length-too-short", {
            let mut d = der(&r, &sv);
            d[1] -= 1;
            d
        }),
        dv("trailing-byte", [der(&r, &sv), vec![0]].concat()),
        dv("wrong-sequence-tag", {
            let mut d = der(&r, &sv);
            d[0] = 0x31;
            d
        }),
        dv("wrong-integer-tag", {
            let mut d = der(&r, &sv);
            d[2] = 0x03;
            d
        }),
        dv("missing-s", {
            let mut v = vec![0x30, (ri.len() + 2) as u8, 0x02, ri.len() as u8];
            v.extend_from_slice(&ri);
            v
        }),
        dv("raw-r-s", [r.to_vec(), sv.to_vec()].concat()),
        dv("empty", Vec::new()),
    ];

    pretty(&obj(vec![
        (
            "description",
            s("Strict encodings (FORMAT.md 2 and 3). input: base64 of the raw input bytes. base64/hex: decoded is lowercase hex of the result. timestamp: unix is Unix seconds. der: r and s are the 32-byte big-endian scalars of a valid ECDSA-Sig-Value."),
        ),
        ("base64", arr(base64)),
        ("hex", arr(hex)),
        ("timestamp", arr(timestamp)),
        ("der", arr(der_vectors)),
    ]))
}

// ---------------------------------------------------------------------------
// merkle.json

fn merkle_vectors() -> Vec<u8> {
    let mut vectors = Vec::new();
    let leaves = |size: usize| -> Vec<Vec<u8>> { (0..size).map(|i| format!("leaf-{i}").into_bytes()).collect() };
    let entry =
        |name: String, leaf: &[u8], index: u64, size: u64, hashes: &[[u8; 32]], root: &[u8; 32], valid: bool| {
            obj(vec![
                ("name", s(&name)),
                ("leaf", s(&base64_encode(leaf))),
                ("leafIndex", n(index)),
                ("treeSize", n(size)),
                ("hashes", arr(hashes.iter().map(|h| s(&hex_encode(h))).collect())),
                ("rootHash", s(&hex_encode(root))),
                ("valid", b(valid)),
            ])
        };
    for size in [1usize, 2, 3, 5, 7, 8, 13] {
        let ls = leaves(size);
        let root = mth(&ls);
        for index in 0..size {
            let path = audit_path(index, &ls);
            vectors.push(entry(
                format!("size-{size}-leaf-{index}"),
                &ls[index],
                index as u64,
                size as u64,
                &path,
                &root,
                true,
            ));
        }
    }
    let ls = leaves(7);
    let root = mth(&ls);
    let path = audit_path(3, &ls);
    vectors.push(entry("wrong-leaf".into(), b"leaf-x", 3, 7, &path, &root, false));
    vectors.push(entry("wrong-index".into(), &ls[3], 2, 7, &path, &root, false));
    vectors.push(entry("index-equals-size".into(), &ls[3], 7, 7, &path, &root, false));
    // RFC 9162 inclusion alone does not bind the tree size (Appendix B.8):
    // this proof for size 7 also verifies when presented for size 8.
    vectors.push(entry("other-size-also-verifies".into(), &ls[3], 3, 8, &path, &root, true));
    vectors.push(entry("wrong-size".into(), &ls[3], 3, 4, &path, &root, false));
    vectors.push(entry("missing-hash".into(), &ls[3], 3, 7, &path[..path.len() - 1], &root, false));
    let mut extra = path.clone();
    extra.push(sha256(b"extra"));
    vectors.push(entry("extra-hash".into(), &ls[3], 3, 7, &extra, &root, false));
    let mut swapped = path.clone();
    swapped.swap(0, 1);
    vectors.push(entry("swapped-hashes".into(), &ls[3], 3, 7, &swapped, &root, false));
    let one = leaves(1);
    vectors.push(entry("size-1-extra-hash".into(), &one[0], 0, 1, &[sha256(b"x")], &mth(&one), false));
    vectors.push(entry("size-0".into(), &one[0], 0, 0, &[], &mth(&one), false));
    group(
        "RFC 9162 inclusion proofs (FORMAT.md 4.2). leaf: base64 of the leaf bytes (the leaf hash is SHA-256(0x00 || leaf)); hashes and rootHash: lowercase hex. valid: does the proof verify.",
        vectors,
    )
}

// ---------------------------------------------------------------------------
// artifacts.json and nitro.json

fn artifact_vectors() -> Vec<u8> {
    let payload = canonicalize(&statement_doc());
    let good = artifact_bytes();
    let mut flipped = good.clone();
    flipped[0] ^= 1;
    let case = |name: &str, artifact: &str, bytes: &[u8], ok_: bool| {
        let expect =
            if ok_ { obj(vec![("ok", b(true))]) } else { obj(vec![("ok", b(false)), ("error", s("E_ARTIFACT"))]) };
        obj(vec![("name", s(name)), ("artifact", s(artifact)), ("bytes", s(&base64_encode(bytes))), ("expect", expect)])
    };
    let vectors = vec![
        case("right", "cave.eif", &good, true),
        case("wrong-size-truncated", "cave.eif", &good[..good.len() - 1], false),
        case("wrong-size-extended", "cave.eif", &[good.clone(), vec![0]].concat(), false),
        case("wrong-digest-same-size", "cave.eif", &flipped, false),
        case("unlisted-name", "other.eif", &good, false),
        case("name-differs-in-case", "Cave.eif", &good, false),
        case("empty-file", "cave.eif", b"", false),
    ];
    pretty(&obj(vec![
        (
            "description",
            s("Artifact checks (FORMAT.md 7.7). statement: base64 of a canonical release statement payload. Each vector checks bytes (base64) as the artifact named artifact."),
        ),
        ("statement", s(&base64_encode(&payload))),
        ("vectors", arr(vectors)),
    ]))
}

fn nitro_vectors() -> Vec<u8> {
    let good = nitro_custom();
    let pcr = |label: &str| good.get("nitro").and_then(|n| n.get(label)).cloned().unwrap();
    let with = |f: &dyn Fn(&mut Value)| {
        let mut v = good.clone();
        f(&mut v);
        v
    };
    let case = |name: &str, custom: Value| {
        let expect = match (custom.get("nitro"), custom.as_object().map(|o| o.len())) {
            _ if custom == good => {
                obj(vec![("ok", b(true)), ("pcr0", pcr("pcr0")), ("pcr1", pcr("pcr1")), ("pcr2", pcr("pcr2"))])
            }
            _ => obj(vec![("ok", b(false)), ("error", s("E_SCHEMA"))]),
        };
        obj(vec![("name", s(name)), ("custom", s(&base64_encode(&canonicalize(&custom)))), ("expect", expect)])
    };
    let p0 = pcr("pcr0").as_str().unwrap().to_string();
    let vectors = vec![
        case("valid", good.clone()),
        case("empty-custom", obj(vec![])),
        case("extra-member-in-custom", with(&|v| set(v, &[], "pcr3", s(&p0)))),
        case("extra-member-in-nitro", with(&|v| set(v, &["nitro"], "pcr8", s(&p0)))),
        case(
            "missing-pcr2",
            with(&|v| {
                remove(v, &["nitro"], "pcr2");
            }),
        ),
        case("uppercase-hex", with(&|v| set(v, &["nitro"], "pcr1", s(&p0.to_uppercase())))),
        case("94-hex", with(&|v| set(v, &["nitro"], "pcr1", s(&p0[..94])))),
        case("98-hex", with(&|v| set(v, &["nitro"], "pcr1", s(&format!("{p0}00"))))),
        case("sha256-length", with(&|v| set(v, &["nitro"], "pcr1", s(&p0[..64])))),
        case("integer-value", with(&|v| set(v, &["nitro"], "pcr0", n(0)))),
        case("nitro-not-object", obj(vec![("nitro", arr(vec![]))])),
    ];
    group(
        "The nitro profile accessor (FORMAT.md Appendix A.1). custom: base64 of the canonical custom object of a statement. expect: the PCRs as lowercase hex, or E_SCHEMA.",
        vectors,
    )
}

/// Write every grouped vector file.
pub fn generate(files: &mut Files) {
    files.insert("json.json".into(), json_vectors());
    files.insert("encodings.json".into(), encodings_vectors());
    files.insert("merkle.json".into(), merkle_vectors());
    files.insert("artifacts.json".into(), artifact_vectors());
    files.insert("nitro.json".into(), nitro_vectors());
}
