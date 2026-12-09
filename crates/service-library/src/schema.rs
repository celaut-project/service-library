//! The schema of a signed content: `Signed.Body.context` (nodo c2a61f6f,
//! `src/identity/schemas.py`).
//!
//! A schema names the type of a message and the source files that define it, by their ids.
//! The formal is built from the bytes of the files, as nodo builds it: `contract/celaut.proto`,
//! `contract/extensions/` and the files that they import (the files of `celaut-proto/protos`), and the documents of
//! the language (`contract/descriptors/documents/`, copied in `contract/` of this crate, see
//! `contract/SOURCE`). A reader opens a content only when the context is the schema of the
//! type that it needs, by the exact bytes of the formal (`schemas.is_schema_of`).

use std::sync::OnceLock;

use blake2::{digest::consts::U32, Blake2b, Digest};
use celaut_proto::celaut::Descriptor;

/// The files of `contract/` that this library has, by the path that an import writes.
const CONTRACT: &[(&str, &[u8])] = &[
    ("celaut.proto", celaut_proto::CELAUT_PROTO),
    ("buffer.proto", celaut_proto::BUFFER_PROTO),
    ("extensions/chat.proto", celaut_proto::CHAT_PROTO),
    ("extensions/observe.proto", celaut_proto::OBSERVE_PROTO),
];

/// The file that defines the types of each package (`schemas._ROOTS`), in its order.
const ROOTS: &[(&str, &str)] = &[
    ("celaut.chat.", "extensions/chat.proto"),
    ("celaut.observe.", "extensions/observe.proto"),
    ("celaut.", "celaut.proto"),
];

/// `schemas.LANGUAGE_DOCUMENTS`: the documents of the language of the files and of the
/// encoding of the messages on the wire.
const LANGUAGE_DOCUMENTS: &[&[u8]] = &[
    include_bytes!(
        "../contract/descriptors/documents/protobuf-dev-proto3-spec-7712b0c3.descriptor"
    ),
    include_bytes!("../contract/descriptors/documents/protobuf-dev-encoding-7712b0c3.descriptor"),
];

/// `contract/descriptors/signatures/schemes/ed25519.descriptor` (`signed.signature_scheme`).
const ED25519: &[u8] =
    include_bytes!("../contract/descriptors/signatures/schemes/ed25519.descriptor");

const MARKER: &[u8] = b"\n=== formal\n";

/// A schema of a type of the protos of `celaut-proto`: the type of a signed content.
pub trait Schema: prost::Message + Default {
    /// The full name of the type, for example `celaut.Peer`.
    const TYPE: &'static str;
}

macro_rules! schema_of {
    ($($ty:ident),*) => {$(
        impl Schema for celaut_proto::celaut::$ty {
            const TYPE: &'static str = concat!("celaut.", stringify!($ty));
        }
    )*};
}

schema_of!(
    Peer,
    EstimatedCost,
    BalanceStatement,
    ReputationProof,
    StartReceipt,
    TunnelCheckpoint
);

impl Schema for celaut_proto::celaut::observe::ObserveCheckpoint {
    const TYPE: &'static str = "celaut.observe.ObserveCheckpoint";
}

impl Schema for celaut_proto::celaut::chat::ChatEntry {
    const TYPE: &'static str = "celaut.chat.ChatEntry";
}

fn blake2b_256_hex(data: &[u8]) -> String {
    let mut hasher = Blake2b::<U32>::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// `descriptor_file.formal_id`: `<type>:<digest>`, the type being the digest of the empty
/// input (`hash_type`).
pub(crate) fn formal_id(formal: &[u8]) -> String {
    format!("{}:{}", blake2b_256_hex(b""), blake2b_256_hex(formal))
}

/// The tags, the prose and the formal of the bytes of a descriptor file
/// (`descriptor_file.parse`). `None` where `parse` raises.
pub(crate) fn parse(data: &[u8]) -> Option<Descriptor> {
    if !data.ends_with(b"\n") || !data.starts_with(b"tags:") {
        return None;
    }
    let at = data.windows(MARKER.len()).position(|w| w == MARKER)?;
    let (head, formal) = (&data[..at], &data[at + MARKER.len()..data.len() - 1]);
    if head.contains(&b'\r') || formal.is_empty() {
        return None;
    }
    let text = std::str::from_utf8(head).ok()?;
    let (first, prose) = text.split_once('\n').unwrap_or((text, ""));
    let tags = first["tags:".len()..]
        .split(',')
        .map(py_strip)
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect();
    Some(Descriptor {
        tags,
        prose: prose.trim_matches('\n').to_string(),
        formal: formal.to_vec(),
    })
}

/// Python `str.isspace` of one character: what `\s` and `str.strip()` read as white space.
fn py_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

pub(crate) fn py_strip(s: &str) -> &str {
    s.trim_matches(py_space)
}

/// The signature scheme of nodo, as `signed.signature_scheme` reads it from its file.
pub fn signature_scheme() -> Descriptor {
    parse(ED25519).expect("the file of ed25519 is a descriptor file")
}

/// The imports of `text`: `schemas._IMPORT.findall`, the pattern
/// `^\s*import\s+(?:public\s+|weak\s+)?"([^"]+)"\s*;` with `re.MULTILINE`, read by hand. Its
/// parts never give back a character, so one try at each start of a line is the search.
fn imports(text: &str) -> Vec<String> {
    let c: Vec<char> = text.chars().collect();
    let spaces = |mut i: usize| {
        while i < c.len() && py_space(c[i]) {
            i += 1;
        }
        i
    };
    let word = |i: usize, w: &str| {
        let w: Vec<char> = w.chars().collect();
        (c.len() >= i + w.len() && c[i..i + w.len()] == w[..]).then_some(i + w.len())
    };
    let at = |i: usize| -> Option<(String, usize)> {
        let i = word(spaces(i), "import")?;
        let mut j = spaces(i);
        if j == i {
            return None;
        }
        for w in ["public", "weak"] {
            if let Some(k) = word(j, w) {
                let after = spaces(k);
                if after > k && c.get(after) == Some(&'"') {
                    j = after;
                    break;
                }
            }
        }
        if c.get(j) != Some(&'"') {
            return None;
        }
        let end = j + 1 + c[j + 1..].iter().position(|&x| x == '"')?;
        if end == j + 1 {
            return None;
        }
        let semi = spaces(end + 1);
        (c.get(semi) == Some(&';')).then(|| (c[j + 1..end].iter().collect(), semi + 1))
    };
    let mut out = Vec::new();
    let mut i = 0;
    while i <= c.len() {
        if i == 0 || c[i - 1] == '\n' {
            if let Some((name, end)) = at(i) {
                out.push(name);
                i = end;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn read(rel: &str) -> Option<&'static [u8]> {
    CONTRACT.iter().find(|(r, _)| *r == rel).map(|(_, b)| *b)
}

/// `rel` and each file that it imports, at all depths (`schemas._closure`). `None` for a file
/// that this library does not have (nodo raises).
fn closure(root: &str) -> Option<Vec<String>> {
    let mut seen: Vec<String> = Vec::new();
    let mut todo = vec![root.to_string()];
    while let Some(rel) = todo.pop() {
        if seen.contains(&rel) {
            continue;
        }
        let text = std::str::from_utf8(read(&rel)?).ok()?;
        todo.extend(imports(text));
        seen.push(rel);
    }
    Some(seen)
}

/// The file that defines `type_name` (`schemas.root_of`). `None` for a type of no known
/// package, or of a package whose files this library does not have.
fn root_of(type_name: &str) -> Option<&'static str> {
    ROOTS
        .iter()
        .find(|(prefix, _)| type_name.starts_with(prefix))
        .map(|(_, root)| *root)
}

/// The line `language`: the ids of the documents of the language, sorted (`schemas.language`).
fn language() -> &'static str {
    static LANGUAGE: OnceLock<String> = OnceLock::new();
    LANGUAGE.get_or_init(|| {
        let mut ids: Vec<String> = LANGUAGE_DOCUMENTS
            .iter()
            .map(|d| formal_id(&parse(d).expect("a document is a descriptor file").formal))
            .collect();
        ids.sort();
        ids.join(",")
    })
}

/// The line `files` of the schemas of each root, hashed one time (`schemas._formal`).
fn files_of(root: &str) -> Option<&'static str> {
    static CELAUT: OnceLock<Option<String>> = OnceLock::new();
    static CHAT: OnceLock<Option<String>> = OnceLock::new();
    static OBSERVE: OnceLock<Option<String>> = OnceLock::new();
    let files = |root: &str| {
        let mut files: Vec<String> = closure(root)?
            .iter()
            .map(|rel| format!("{rel} {}", formal_id(read(rel).unwrap_or_default())))
            .collect();
        files.sort();
        Some(files.join(","))
    };
    let cell = match root {
        "celaut.proto" => &CELAUT,
        "extensions/chat.proto" => &CHAT,
        "extensions/observe.proto" => &OBSERVE,
        _ => return None,
    };
    cell.get_or_init(|| files(root)).as_deref()
}

/// The formal of the schema of `type_name` (`schemas._formal`): the `key=value` lines of
/// `node_identity.component_formal`, sorted by key. `None` where nodo raises.
pub fn formal(type_name: &str) -> Option<Vec<u8>> {
    let root = root_of(type_name)?;
    let pairs = std::collections::BTreeMap::from([
        ("class", "schema"),
        ("name", type_name),
        ("type", type_name),
        ("root", root),
        ("files", files_of(root)?),
        ("language", language()),
    ]);
    let lines: Vec<String> = pairs.iter().map(|(k, v)| format!("{k}={v}")).collect();
    Some(lines.join("\n").into_bytes())
}

/// The schema of `type_name` (for example `celaut.Peer`), as nodo writes it in a context
/// (`schemas.schema`).
pub fn schema(type_name: &str) -> Option<Descriptor> {
    Some(Descriptor {
        tags: vec![type_name.to_string()],
        prose: String::new(),
        formal: formal(type_name)?,
    })
}

/// Whether `context` is the schema of `type_name` that this library knows, by the bytes of
/// the formal (`schemas.is_schema_of`). An absent context has an empty formal: never.
pub fn is_schema_of(context: Option<&Descriptor>, type_name: &str) -> bool {
    let given = context.map(|c| c.formal.as_slice()).unwrap_or_default();
    !given.is_empty() && formal(type_name).as_deref() == Some(given)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The formal of the schema of `celaut.Peer`, as nodo c2a61f6f prints it
    /// (`schemas.schema("celaut.Peer").formal`).
    const PEER: &str = "class=schema\nfiles=buffer.proto 0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8:e81a67d4792299578b77e60692329e33dd1fa6241715d606c89e178ea120cb7e,celaut.proto 0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8:92f7ca4b9bd8776fd580398d6d5ba032848ba4862eace6b859a7221fd40267e8\nlanguage=0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8:592ccf98c3898ffbb98816f77b229be43827296abdfee445900cdbb1312463a9,0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8:5f25c490fc14d29f6b59b94fcbb4f1e03a4f25468c8b8257d122410bc38015d9\nname=celaut.Peer\nroot=celaut.proto\ntype=celaut.Peer";

    #[test]
    fn the_schema_of_peer_is_the_one_of_nodo() {
        assert_eq!(formal("celaut.Peer").unwrap(), PEER.as_bytes());
        let s = schema("celaut.Peer").unwrap();
        assert_eq!(s.tags, ["celaut.Peer"]);
        assert!(is_schema_of(Some(&s), "celaut.Peer"));
        assert!(!is_schema_of(Some(&s), "celaut.EstimatedCost"));
        assert!(!is_schema_of(None, "celaut.Peer"));
    }

    /// The schemas of the extensions are the ones of nodo c2a61f6f: the SHA-256 of
    /// `schemas._formal(type_name)` as nodo computes it (the formal is long).
    #[test]
    fn the_schemas_of_the_extensions_are_the_ones_of_nodo() {
        let sha256 = |t: &str| {
            hex::encode(ring::digest::digest(
                &ring::digest::SHA256,
                &formal(t).unwrap(),
            ))
        };
        assert_eq!(
            sha256("celaut.observe.ObserveCheckpoint"),
            "6faba385ea293fe06cd8c06887b514520cf601a36fe15d51002b2873c3544f72"
        );
        assert_eq!(
            sha256("celaut.chat.ChatEntry"),
            "9987cbcca782cfec8557903c2acd91d0a021b1ac3e23072cee72415c88597840"
        );
        assert_eq!(
            closure("extensions/chat.proto").unwrap(),
            ["extensions/chat.proto", "celaut.proto", "buffer.proto"]
        );
    }

    #[test]
    fn a_type_of_no_known_package_has_no_schema() {
        assert_eq!(formal("other.Peer"), None);
    }

    #[test]
    fn imports_read_as_the_pattern_of_nodo() {
        let text = "syntax = \"proto3\";\nimport \"a.proto\";\n  import public \"b.proto\" ;\n\nimport weak\n\"c.proto\";\nx import \"d.proto\";\nimport\"e.proto\";\nimport publicx \"f.proto\";";
        assert_eq!(imports(text), ["a.proto", "b.proto", "c.proto"]);
        assert_eq!(
            closure("celaut.proto").unwrap(),
            ["celaut.proto", "buffer.proto"]
        );
    }

    #[test]
    fn the_scheme_is_the_file_of_nodo() {
        let s = signature_scheme();
        assert_eq!(s.tags, ["ed25519"]);
        assert!(s.prose.starts_with("EdDSA over edwards25519"));
        assert_eq!(s.formal, crate::signing::SCHEME_FORMAL.as_bytes());
    }
}
