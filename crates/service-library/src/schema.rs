//! The schema of a signed content: `Signed.Body.context` (nodo `src/identity/schemas.py`).
//!
//! A schema names a type of a message and gives its definition: the text of the `.proto`
//! source of that type and of each type that it reaches, with their comments, and nothing
//! else of the files. A formal has no newline in a value, so the text is a document, and the
//! formal names it by its id (`documents`). The other lines are `base` (the id of the stone),
//! `class` (the id of the class descriptor of a schema), `language` (the ids of the documents
//! of the language) and `type`.
//!
//! The text is built from the bytes of the files of `celaut-proto/protos` and the documents
//! in `contract/` of this crate (see `contract.lock`), as nodo builds it, so a change to a
//! byte of a definition, also of a comment, is a new schema. A reader opens a content only
//! when the context is the schema of the type that it needs, by the exact bytes of the
//! formal (`schemas.is_schema_of`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Mutex, OnceLock};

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

/// `contract/descriptors/documents/stone.descriptor`: the document that teaches a reader, from
/// the laws of the universe only, all that it needs to read the other bytes (`schemas.base`).
const STONE: &[u8] = include_bytes!("../contract/descriptors/documents/stone.descriptor");

/// `contract/descriptors/classes/schema.descriptor`: the class descriptor of a schema. Its id
/// is the value of the line `class` (`descriptor_file.class_id("schema")`).
const SCHEMA_CLASS: &[u8] = include_bytes!("../contract/descriptors/classes/schema.descriptor");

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

/// The value of the line `base`: the id of the stone (`schemas.base`).
fn base() -> &'static str {
    static BASE: OnceLock<String> = OnceLock::new();
    BASE.get_or_init(|| formal_id(&parse(STONE).expect("the stone is a descriptor file").formal))
}

/// The value of the line `class`: the id of the class descriptor of a schema
/// (`descriptor_file.class_id("schema")`).
fn class() -> &'static str {
    static CLASS: OnceLock<String> = OnceLock::new();
    CLASS.get_or_init(|| formal_id(&parse(SCHEMA_CLASS).expect("a class descriptor file").formal))
}

/// A character of the pattern `\w` of Python.
fn py_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn skip_spaces(c: &[char], mut i: usize) -> usize {
    while i < c.len() && py_space(c[i]) {
        i += 1;
    }
    i
}

fn word_at(c: &[char], i: usize, w: &str) -> Option<usize> {
    let w: Vec<char> = w.chars().collect();
    (c.len() >= i + w.len() && c[i..i + w.len()] == w[..]).then_some(i + w.len())
}

/// `schemas._blank_comments_and_strings`: the text with each comment and each string as
/// spaces (same length, same new lines).
fn blank_comments_and_strings(text: &[char]) -> Vec<char> {
    let n = text.len();
    let mut out = Vec::with_capacity(n);
    let mut i = 0;
    while i < n {
        let j = if text[i] == '/' && text.get(i + 1) == Some(&'/') {
            text[i..]
                .iter()
                .position(|&c| c == '\n')
                .map_or(n, |p| i + p)
        } else if text[i] == '/' && text.get(i + 1) == Some(&'*') {
            (i + 2..n)
                .find(|&k| text[k] == '*' && text.get(k + 1) == Some(&'/'))
                .map_or(n, |k| k + 2)
        } else if text[i] == '"' || text[i] == '\'' {
            let mut j = i + 1;
            while j < n && text[j] != text[i] {
                j += if text[j] == '\\' { 2 } else { 1 };
            }
            (j + 1).min(n)
        } else {
            out.push(text[i]);
            i += 1;
            continue;
        };
        out.extend(
            text[i..j]
                .iter()
                .map(|&c| if c == '\n' { '\n' } else { ' ' }),
        );
        i = j;
    }
    out
}

/// A message, an enum or a service of the top level of a file, with its comments
/// (`schemas._Definition`).
struct Definition {
    name: String,
    /// As the file has it, with the comment before it.
    text: String,
    /// The same, with no comment and no string.
    code: String,
}

fn brace(c: char) -> i32 {
    match c {
        '{' => 1,
        '}' => -1,
        _ => 0,
    }
}

/// `schemas._DEFINITION.match(code, at)`: `(?:message|enum|service)\s+(\w+)\s*\{`. The name,
/// and the index after the brace.
fn match_definition(code: &[char], at: usize) -> Option<(String, usize)> {
    let i = ["message", "enum", "service"]
        .iter()
        .find_map(|w| word_at(code, at, w))?;
    let start = skip_spaces(code, i);
    if start == i {
        return None;
    }
    let end = (start..code.len())
        .find(|&k| !py_word(code[k]))
        .unwrap_or(code.len());
    if end == start {
        return None;
    }
    let brace_at = skip_spaces(code, end);
    (code.get(brace_at) == Some(&'{')).then(|| (code[start..end].iter().collect(), brace_at + 1))
}

/// `schemas._definitions`: the definitions of the top level of the file, in its order.
fn definitions(source: &str) -> Vec<Definition> {
    let chars: Vec<char> = source.chars().collect();
    let code = blank_comments_and_strings(&chars);
    let lines: Vec<&str> = source.split('\n').collect();
    let mut starts = vec![0usize];
    for line in &lines[..lines.len() - 1] {
        starts.push(starts[starts.len() - 1] + line.chars().count() + 1);
    }
    let mut found = Vec::new();
    let mut depth = 0i32;
    let mut i = 0;
    while i < code.len() {
        if depth == 0 && (i == 0 || code[i - 1] == '\n') {
            if let Some((name, mut j)) = match_definition(&code, i) {
                let mut level = 1;
                while j < code.len() && level != 0 {
                    level += brace(code[j]);
                    j += 1;
                }
                let end = code[j..]
                    .iter()
                    .position(|&c| c == '\n')
                    .map_or(code.len(), |p| j + p);
                let mut first = starts
                    .iter()
                    .position(|&s| s == i)
                    .expect("the start of a line");
                while first > 0
                    && lines[first - 1]
                        .trim_start_matches(py_space)
                        .starts_with("//")
                {
                    first -= 1;
                }
                found.push(Definition {
                    name,
                    text: chars[starts[first]..end].iter().collect(),
                    code: code[i..end].iter().collect(),
                });
                i = end;
                continue;
            }
        }
        depth += brace(code[i]);
        i += 1;
    }
    found
}

/// `schemas._IDENTIFIER.findall`: `[A-Za-z_]\w*`.
fn identifiers(code: &str) -> Vec<String> {
    let c: Vec<char> = code.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < c.len() {
        if c[i].is_ascii_alphabetic() || c[i] == '_' {
            let end = (i..c.len()).find(|&k| !py_word(c[k])).unwrap_or(c.len());
            out.push(c[i..end].iter().collect());
            i = end;
        } else {
            i += 1;
        }
    }
    out
}

/// The name of the package and the rest of the line, for a line `package a.b;`
/// (`schemas._PACKAGE`, read in one line).
fn package_in(line: &str) -> Option<(&str, &str)> {
    let rest = line.strip_prefix("package")?;
    let name = rest.trim_start_matches(py_space);
    if name.len() == rest.len() {
        return None;
    }
    let after_name = name.trim_start_matches(|c: char| py_word(c) || c == '.');
    let name_len = name.len() - after_name.len();
    let after = after_name.trim_start_matches(py_space).strip_prefix(';')?;
    (name_len > 0).then(|| (&name[..name_len], after))
}

/// Whether the line is one of the two forms of `schemas._HEADER`: `syntax = ...;` or
/// `package a.b;`, with nothing after the `;` but white space.
fn is_header(line: &str) -> bool {
    if let Some(rest) = line.strip_prefix("syntax") {
        return rest.trim_start_matches(py_space).starts_with('=')
            && line.trim_end_matches(py_space).ends_with(';');
    }
    package_in(line).is_some_and(|(_, after)| after.trim_start_matches(py_space).is_empty())
}

/// The text of the definition of `type_name` and of each type that it reaches, at all
/// depths (`schemas._extracts`): one `(file, text)` for each file that has a definition of
/// the closure, in the order of the closure. The text is the header of the file (`syntax`
/// and `package`) and the definitions, with the comments, in the order of the file. `None`
/// where nodo raises.
fn extracts(type_name: &str) -> Option<Vec<(String, Vec<u8>)>> {
    let root = root_of(type_name)?;
    let sources: Vec<(String, String)> = closure(root)?
        .into_iter()
        .map(|rel| {
            let text = String::from_utf8(read(&rel)?.to_vec()).ok()?;
            Some((rel, text))
        })
        .collect::<Option<_>>()?;
    let defs: Vec<Vec<Definition>> = sources.iter().map(|(_, text)| definitions(text)).collect();
    // The root is the first file: its names win.
    let mut by_name: HashMap<&str, (usize, usize)> = HashMap::new();
    for (r, file) in defs.iter().enumerate() {
        for (d, def) in file.iter().enumerate() {
            by_name.entry(def.name.as_str()).or_insert((r, d));
        }
    }
    let package = sources[0].1.split('\n').find_map(package_in)?.0;
    let first = type_name
        .strip_prefix(package)?
        .strip_prefix('.')?
        .split('.')
        .next()?;
    if by_name.get(first)?.0 != 0 {
        return None;
    }
    let mut needed: HashSet<String> = HashSet::from([first.to_string()]);
    let mut todo = vec![first.to_string()];
    while let Some(name) = todo.pop() {
        let (r, d) = by_name[name.as_str()];
        for word in identifiers(&defs[r][d].code) {
            if by_name.contains_key(word.as_str()) && needed.insert(word.clone()) {
                todo.push(word);
            }
        }
    }
    let mut out = Vec::new();
    for (r, (rel, text)) in sources.iter().enumerate() {
        let chosen: Vec<&str> = defs[r]
            .iter()
            .enumerate()
            .filter(|(d, def)| needed.contains(&def.name) && by_name[def.name.as_str()] == (r, *d))
            .map(|(_, def)| def.text.as_str())
            .collect();
        if !chosen.is_empty() {
            let header: Vec<&str> = text
                .split('\n')
                .filter(|line| is_header(line))
                .map(|line| line.trim_matches(py_space))
                .collect();
            out.push((
                rel.clone(),
                format!("{}\n\n{}\n", header.join("\n"), chosen.join("\n\n")).into_bytes(),
            ));
        }
    }
    Some(out)
}

/// The formal of the schema of `type_name` (`schemas._formal`): the `key=value` lines of
/// `node_identity.component_formal`, sorted by key. `None` where nodo raises.
pub fn formal(type_name: &str) -> Option<Vec<u8>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Option<Vec<u8>>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    let lock = || cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(hit) = lock().get(type_name) {
        return hit.clone();
    }
    let built = (|| {
        let mut ids: Vec<String> = extracts(type_name)?
            .iter()
            .map(|(_, t)| formal_id(t))
            .collect();
        ids.sort();
        let documents = ids.join(",");
        let pairs = BTreeMap::from([
            ("base", base()),
            ("class", class()),
            ("documents", documents.as_str()),
            ("language", language()),
            ("type", type_name),
        ]);
        let lines: Vec<String> = pairs.iter().map(|(k, v)| format!("{k}={v}")).collect();
        Some(lines.join("\n").into_bytes())
    })();
    lock().insert(type_name.to_string(), built.clone());
    built
}

/// The documents that the formal of `schema(type_name)` names (`schemas.documents`): a
/// message that holds the schema can hold them in its bibliography. The formal of each one
/// is its text.
pub fn documents(type_name: &str) -> Option<Vec<Descriptor>> {
    Some(
        extracts(type_name)?
            .into_iter()
            .map(|(rel, text)| Descriptor {
                tags: vec![format!("{type_name} ({rel})")],
                prose: String::new(),
                formal: text,
            })
            .collect(),
    )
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

    fn sha256(data: &[u8]) -> String {
        hex::encode(ring::digest::digest(&ring::digest::SHA256, data))
    }

    /// The formal of the schema of `celaut.Peer`, as nodo `dev` dd19a1e4 prints it
    /// (`schemas.schema("celaut.Peer").formal`).
    const PEER: &str = "base=0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8:e87dfc518596a949795946ee8af1733921131a55d8f9e18361639e92187e74dd\nclass=0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8:56628da5ea6540504378d9adfaa44de9916fecdfa0435ec1d1d8467220a6c99b\ndocuments=0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8:520cc1521ab6e49e5c50a040023ae19dc29916487adef7a3b402c79b99b32f2f\nlanguage=0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8:592ccf98c3898ffbb98816f77b229be43827296abdfee445900cdbb1312463a9,0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8:5f25c490fc14d29f6b59b94fcbb4f1e03a4f25468c8b8257d122410bc38015d9\ntype=celaut.Peer";

    #[test]
    fn the_schema_of_peer_is_the_one_of_nodo() {
        assert_eq!(formal("celaut.Peer").unwrap(), PEER.as_bytes());
        let s = schema("celaut.Peer").unwrap();
        assert_eq!(s.tags, ["celaut.Peer"]);
        assert!(is_schema_of(Some(&s), "celaut.Peer"));
        assert!(!is_schema_of(Some(&s), "celaut.EstimatedCost"));
        assert!(!is_schema_of(None, "celaut.Peer"));
    }

    /// The SHA-256 of `schemas._formal(type_name)` of nodo `dev` dd19a1e4, for each type that
    /// a signed content has here, and for `celaut.Service`.
    #[test]
    fn the_schemas_are_the_ones_of_nodo() {
        for (type_name, digest) in [
            (
                "celaut.Peer",
                "84aaea4fefbea468d66ef241c4626943d14f96d1bcc51237f1b040a009ee727c",
            ),
            (
                "celaut.EstimatedCost",
                "286754697f0830bc2917868c070a59ce6692f7664b64f175adf8c2eea273bf71",
            ),
            (
                "celaut.BalanceStatement",
                "9393b9728d2d4dbd8212fdd2c69c306da28ff396daa99ae185ffaf78d90985ca",
            ),
            (
                "celaut.ReputationProof",
                "f37618cd9d23ac53095a97349d765853d97cddb606d3a21a8787f3bbb0426b42",
            ),
            (
                "celaut.StartReceipt",
                "92e6f9e5608fb8bf0edcc2da23fbb3a1b6582a83e9445af7c1c9de2c241384d0",
            ),
            (
                "celaut.TunnelCheckpoint",
                "b8aa9532dbc5d8a425302686dadf1ddd4546629a48b809ebc853253b563d19b8",
            ),
            (
                "celaut.observe.ObserveCheckpoint",
                "3e61e7d87c2a99c102a482a90e7c62aba7216a88e8e933d7feaffb9f3f179e06",
            ),
            (
                "celaut.chat.ChatEntry",
                "c7fe68368e5a1c1057646fcbacc01ccde1c22120c363f8437bd5e4d9668d92a4",
            ),
            (
                "celaut.Service",
                "688747c035c6bbba72f2a2f685d38d6771f5af663e92779459f5fdc904d7327a",
            ),
        ] {
            assert_eq!(sha256(&formal(type_name).unwrap()), digest, "{type_name}");
        }
    }

    /// The documents of the formal: each file that has a definition of the closure, in the
    /// order of the closure, with the length and the SHA-256 of its text, as nodo prints them.
    #[test]
    fn the_documents_are_the_texts_of_nodo() {
        for (type_name, expected) in [
            (
                "celaut.Peer",
                vec![(
                    "celaut.proto",
                    19327,
                    "c9be35007d9b47656721b625ab4b1e814de138a90a40678a3982f126eef291da",
                )],
            ),
            (
                "celaut.Service",
                vec![(
                    "celaut.proto",
                    35000,
                    "ca805409490d62fcb12bece167d5650d2cee632b3867445cc93d46674a28e0a5",
                )],
            ),
            (
                "celaut.observe.ObserveCheckpoint",
                vec![
                    (
                        "extensions/observe.proto",
                        1611,
                        "b25dfa5fe1599faf7c25588a099a336f75814c364c769b3cd8b95977bb51ac7c",
                    ),
                    (
                        "celaut.proto",
                        720,
                        "53a071215bbbdc6392cb4356cc8c1c96239d845495be8731efebb1a5368027bc",
                    ),
                ],
            ),
            (
                "celaut.chat.ChatEntry",
                vec![
                    (
                        "extensions/chat.proto",
                        1723,
                        "3ad4f28de1e5dda0406d98d54a2ec6a772cafcd55297d3974c0bec8967a7dd76",
                    ),
                    (
                        "celaut.proto",
                        376,
                        "469f1e8ec035c4575f220f88e03eb03cbd7e8c21b04bd525d8dc4d524f8be381",
                    ),
                ],
            ),
        ] {
            let got: Vec<(String, usize, String)> = extracts(type_name)
                .unwrap()
                .into_iter()
                .map(|(rel, text)| (rel, text.len(), sha256(&text)))
                .collect();
            let want: Vec<(String, usize, String)> = expected
                .into_iter()
                .map(|(rel, len, digest)| (rel.to_string(), len, digest.to_string()))
                .collect();
            assert_eq!(got, want, "{type_name}");
        }
        let held = documents("celaut.chat.ChatEntry").unwrap();
        assert_eq!(
            held[0].tags,
            ["celaut.chat.ChatEntry (extensions/chat.proto)"]
        );
        assert_eq!(held[1].formal.len(), 376);
        assert!(documents("other.Peer").is_none());
    }

    #[test]
    fn a_schema_holds_only_the_types_that_its_root_reaches() {
        let text = |t: &str| String::from_utf8(extracts(t).unwrap().remove(0).1).unwrap();
        let peer = text("celaut.Peer");
        assert!(peer.starts_with("syntax = \"proto3\";\npackage celaut;\n\n"));
        assert!(peer.contains("message Peer {"));
        assert!(!peer.contains("message Service {"));
        assert!(!peer.contains("service Gateway"));
        assert!(text("celaut.Service").contains("message Service {"));
    }

    #[test]
    fn a_type_of_no_known_package_has_no_schema() {
        assert_eq!(formal("other.Peer"), None);
        assert_eq!(formal("celaut.NotAType"), None);
        assert_eq!(formal("celaut.chat.Service"), None);
    }

    #[test]
    fn the_definitions_of_a_file_are_read_as_nodo_reads_them() {
        let source = "syntax = \"proto3\";\npackage p;\n\n// The banner.\n\n// Leads A.\n// More.\nmessage A {\n  // A } in a comment.\n  string s = 1; // and \"{\" in a comment\n  B b = 2;\n  message Inner {}\n}\n\nenum B { X = 0; }\n\nservice S {\n  rpc Do (A) returns (B);\n}\n";
        let found = definitions(source);
        let names: Vec<&str> = found.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, ["A", "B", "S"]);
        assert!(found[0]
            .text
            .starts_with("// Leads A.\n// More.\nmessage A {"));
        assert!(found[0].text.ends_with("message Inner {}\n}"));
        assert!(!found[0].code.contains("comment"));
        assert_eq!(found[1].text, "enum B { X = 0; }");
        assert_eq!(
            identifiers(&found[0].code)
                .iter()
                .filter(|w| *w == "B")
                .count(),
            1
        );
        assert_eq!(
            source
                .split('\n')
                .filter(|l| is_header(l))
                .collect::<Vec<_>>(),
            ["syntax = \"proto3\";", "package p;"]
        );
        assert_eq!(package_in("package a.b ;"), Some(("a.b", "")));
        assert_eq!(package_in("packages a;"), None);
        assert!(!is_header("syntax = \"proto3\"; // c"));
    }

    #[test]
    fn imports_read_as_the_pattern_of_nodo() {
        let text = "syntax = \"proto3\";\nimport \"a.proto\";\n  import public \"b.proto\" ;\n\nimport weak\n\"c.proto\";\nx import \"d.proto\";\nimport\"e.proto\";\nimport publicx \"f.proto\";";
        assert_eq!(imports(text), ["a.proto", "b.proto", "c.proto"]);
        assert_eq!(
            closure("celaut.proto").unwrap(),
            ["celaut.proto", "buffer.proto"]
        );
        assert_eq!(
            closure("extensions/chat.proto").unwrap(),
            ["extensions/chat.proto", "celaut.proto", "buffer.proto"]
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
