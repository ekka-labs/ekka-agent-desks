//! A strict reader for the YAML a provider profile is written in: block mappings and lists, a list or mapping in
//! brackets on one line (`[a, b]`, `{ method: GET, path: "**" }`), and plain, single-quoted or double-quoted text on
//! one line. Everything else YAML allows is refused with its line number: anchors, aliases, tags, block text (`|`,
//! `>`), brackets that run over several lines, a second document, a tab, a key given twice. A plain value that one
//! YAML reader takes as text and another as a number, a date, a null or a yes or no is refused as well; in quotes it
//! is text everywhere. So a file means here what it means to OpenShell's own reader, or it is refused.

/// One value of a profile file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Yaml {
    Str(String),
    Int(i64),
    Bool(bool),
    List(Vec<Yaml>),
    /// In the file's order. A key is never given twice.
    Map(Vec<(String, Yaml)>),
}

/// The deepest nesting read. A provider profile needs five.
const MAX_DEPTH: usize = 16;

struct Line<'a> {
    no: usize,
    indent: usize,
    text: &'a str,
}

/// The one document in `text`.
pub fn parse(text: &str) -> Result<Yaml, String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines = Vec::new();
    for (i, raw) in text.split('\n').enumerate() {
        let no = i + 1;
        let content = strip_comment(raw.strip_suffix('\r').unwrap_or(raw));
        if content.is_empty() {
            continue;
        }
        let body = content.trim_start_matches(' ');
        let indent = content.len() - body.len();
        if body.contains('\t') {
            return Err(format!("line {no}: a tab; indent and separate with spaces only"));
        }
        if body.chars().any(char::is_control) {
            return Err(format!("line {no}: a control character (a carriage return inside a line, say); remove it"));
        }
        if body == "---" && lines.is_empty() {
            continue;
        }
        if body == "---" || body == "..." || (indent == 0 && body.starts_with('%')) {
            return Err(format!("line {no}: one document only, with no directive"));
        }
        lines.push(Line { no, indent, text: body });
    }
    let mut p = Parser { lines, at: 0 };
    let first = p.lines.first().ok_or("the file holds nothing")?;
    if first.indent != 0 {
        return Err(format!("line {}: the first line is indented", first.no));
    }
    let v = p.node(0, 0)?;
    match p.lines.get(p.at) {
        Some(l) => Err(format!("line {}: not part of the profile above it (check its indentation)", l.no)),
        None => Ok(v),
    }
}

/// The line without its comment (a `#` at its start or after a space, outside quotes) and trailing spaces.
fn strip_comment(line: &str) -> &str {
    let b = line.as_bytes();
    let (mut single, mut double, mut escaped) = (false, false, false);
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        i += 1;
        if double {
            match c {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => double = false,
                _ => {}
            }
            continue;
        }
        if single {
            // `''` is a quote inside single-quoted text.
            if c == b'\'' && b.get(i) == Some(&b'\'') {
                i += 1;
            } else {
                single = c != b'\'';
            }
            continue;
        }
        // A quote opens quoted text only where a value starts; inside plain text it is a character.
        let at = i - 1;
        let value_start = at == 0 || matches!(b[at - 1], b' ' | b'[' | b'{' | b',');
        match c {
            b'"' if value_start => double = true,
            b'\'' if value_start => single = true,
            b'#' if at == 0 || b[at - 1] == b' ' => return line[..at].trim_end(),
            _ => {}
        }
    }
    line.trim_end()
}

/// A list item: `-` alone, or followed by a space.
fn is_item(text: &str) -> bool {
    text == "-" || text.starts_with("- ")
}

struct Parser<'a> {
    lines: Vec<Line<'a>>,
    at: usize,
}

impl<'a> Parser<'a> {
    /// The block whose first line is the current one, at `indent`.
    fn node(&mut self, indent: usize, depth: usize) -> Result<Yaml, String> {
        let l = &self.lines[self.at];
        if depth > MAX_DEPTH {
            return Err(format!("line {}: nested more than {MAX_DEPTH} deep", l.no));
        }
        if is_item(l.text) {
            self.list(indent, depth)
        } else {
            self.map(indent, depth)
        }
    }

    /// The value of a key or item whose line held nothing after it: the deeper block on the next lines.
    fn nested(&mut self, indent: usize, depth: usize, no: usize, what: &str) -> Result<Yaml, String> {
        match self.lines.get(self.at) {
            Some(n) if n.indent > indent => {
                let at = n.indent;
                self.node(at, depth + 1)
            }
            _ => Err(format!("line {no}: {what} has no value")),
        }
    }

    fn list(&mut self, indent: usize, depth: usize) -> Result<Yaml, String> {
        let mut items = Vec::new();
        while let Some(l) = self.lines.get(self.at) {
            if l.indent != indent || !is_item(l.text) {
                break;
            }
            let (no, text) = (l.no, l.text);
            let rest = text[1..].trim_start_matches(' ');
            if rest.is_empty() {
                self.at += 1;
                items.push(self.nested(indent, depth, no, "a list item")?);
            } else if is_item(rest) {
                return Err(format!(
                    "line {no}: a list inside a list on one line; put the inner list on lines of its own"
                ));
            } else if starts_entry(rest, no)? {
                // `- name: value`: a mapping whose keys line up with this first one.
                let column = indent + (text.len() - rest.len());
                self.lines[self.at] = Line { no, indent: column, text: rest };
                items.push(self.map(column, depth + 1)?);
            } else {
                items.push(value(rest, no)?);
                self.at += 1;
            }
        }
        self.end_of_block(indent)?;
        Ok(Yaml::List(items))
    }

    fn map(&mut self, indent: usize, depth: usize) -> Result<Yaml, String> {
        let mut entries: Vec<(String, Yaml)> = Vec::new();
        while let Some(l) = self.lines.get(self.at) {
            if l.indent != indent || is_item(l.text) {
                break;
            }
            let no = l.no;
            let (key, rest) = entry(l.text, no)?;
            if entries.iter().any(|(k, _)| *k == key) {
                return Err(format!("line {no}: {key} is given twice"));
            }
            self.at += 1;
            let v = if !rest.is_empty() {
                value(rest, no)?
            } else {
                match self.lines.get(self.at) {
                    // A list may sit at its key's own indentation.
                    Some(n) if n.indent == indent && is_item(n.text) => self.list(indent, depth + 1)?,
                    _ => self.nested(indent, depth, no, &key)?,
                }
            };
            entries.push((key, v));
        }
        self.end_of_block(indent)?;
        Ok(Yaml::Map(entries))
    }

    /// After a block at `indent`, the next line belongs to an outer one, so it is indented less.
    fn end_of_block(&self, indent: usize) -> Result<(), String> {
        match self.lines.get(self.at) {
            Some(l) if l.indent > indent => Err(format!("line {}: indented more than the lines above it", l.no)),
            _ => Ok(()),
        }
    }
}

/// Whether the text after `- ` starts a mapping (`name: value`) rather than being one value.
fn starts_entry(text: &str, no: usize) -> Result<bool, String> {
    match text.as_bytes()[0] {
        b'[' | b'{' => Ok(false),
        b'"' | b'\'' => {
            let (_, used) = quoted(text, no)?;
            let after = text[used..].trim_start_matches(' ');
            Ok(after.strip_prefix(':').is_some_and(|r| r.is_empty() || r.starts_with(' ')))
        }
        _ => Ok(key_end(text).is_some()),
    }
}

/// Where a plain key ends: its first `:` followed by a space or the end of the line.
fn key_end(text: &str) -> Option<usize> {
    let b = text.as_bytes();
    (0..b.len()).find(|&i| b[i] == b':' && (i + 1 == b.len() || b[i + 1] == b' '))
}

/// A `name: value` line, as the name and the text of the value (empty when the value is on the next lines).
fn entry(text: &str, no: usize) -> Result<(String, &str), String> {
    let (key, after) = match text.as_bytes()[0] {
        b'"' | b'\'' => {
            let (k, used) = quoted(text, no)?;
            (k, text[used..].trim_start_matches(' '))
        }
        b'?' | b'[' | b'{' | b'&' | b'*' | b'!' | b'|' | b'>' | b'%' | b'@' | b'`' | b',' | b':' => {
            return Err(format!("line {no}: a key must be a plain name or quoted text"))
        }
        _ => {
            let at = key_end(text).ok_or_else(|| format!("line {no}: expected `name: value`"))?;
            (text[..at].trim_end().to_string(), &text[at..])
        }
    };
    let rest = after
        .strip_prefix(':')
        .filter(|r| r.is_empty() || r.starts_with(' '))
        .ok_or_else(|| format!("line {no}: expected `name: value`"))?;
    if key.is_empty() {
        return Err(format!("line {no}: a key with no name"));
    }
    Ok((key, rest.trim_start_matches(' ')))
}

/// The value written on the rest of a line.
fn value(text: &str, no: usize) -> Result<Yaml, String> {
    match text.as_bytes()[0] {
        b'[' | b'{' => {
            let mut f = Flow { s: text, at: 0, no };
            let v = f.value(0)?;
            f.space();
            if f.at != text.len() {
                return Err(format!("line {no}: text after the closing bracket"));
            }
            Ok(v)
        }
        b'"' | b'\'' => {
            let (s, used) = quoted(text, no)?;
            if !text[used..].trim().is_empty() {
                return Err(format!("line {no}: text after the closing quote"));
            }
            Ok(Yaml::Str(s))
        }
        _ => plain(text, no),
    }
}

/// Quoted text at the start of `text`, closed on the same line: the text, and how many bytes it took.
fn quoted(text: &str, no: usize) -> Result<(String, usize), String> {
    let unclosed = || format!("line {no}: quoted text must close on the same line");
    let mut out = String::new();
    let mut chars = text.char_indices().skip(1);
    if text.starts_with('\'') {
        while let Some((i, c)) = chars.next() {
            if c != '\'' {
                out.push(c);
            } else if text[i + 1..].starts_with('\'') {
                out.push('\'');
                chars.next();
            } else {
                return Ok((out, i + 1));
            }
        }
        return Err(unclosed());
    }
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Ok((out, i + 1)),
            '\\' => {
                let (_, e) = chars.next().ok_or_else(unclosed)?;
                out.push(match e {
                    '\\' => '\\',
                    '"' => '"',
                    '/' => '/',
                    'n' => '\n',
                    't' => '\t',
                    'r' => '\r',
                    'u' => {
                        let hex: String = (0..4).filter_map(|_| chars.next().map(|(_, h)| h)).collect();
                        u32::from_str_radix(&hex, 16)
                            .ok()
                            .filter(|_| hex.len() == 4)
                            .and_then(char::from_u32)
                            .ok_or_else(|| format!("line {no}: \\u needs four hex digits naming a character"))?
                    }
                    other => return Err(format!("line {no}: the escape \\{other} is not read; write the character")),
                });
            }
            c => out.push(c),
        }
    }
    Err(unclosed())
}

/// A plain value: the rest of a line, or in brackets the text up to `,`, `]` or `}`.
fn plain(s: &str, no: usize) -> Result<Yaml, String> {
    let quote_it = |why: &str| Err(format!("line {no}: {s:?} {why}; put it in quotes if it is text"));
    let Some(&first) = s.as_bytes().first() else {
        // Only spaces of another kind (a no-break space, say), trimmed away: no value at all.
        return Err(format!("line {no}: a value is missing; write it, or put it in quotes"));
    };
    match first {
        b'&' | b'*' | b'!' => {
            return quote_it("starts with an anchor, alias or tag mark, which this reader does not take")
        }
        b'|' | b'>' => return quote_it("is block text (| or >), which this reader does not take"),
        b'%' | b'@' | b'`' | b'?' => return quote_it("starts with a character YAML reserves"),
        _ => {}
    }
    if s.starts_with("- ") || s.contains(": ") || s.ends_with(':') || s.contains(" #") {
        return quote_it("reads as more than one value");
    }
    if s == "true" || s == "false" {
        return Ok(Yaml::Bool(s == "true"));
    }
    let digits = s.strip_prefix('-').unwrap_or(s);
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) && (digits == "0" || !digits.starts_with('0')) {
        return s.parse().map(Yaml::Int).or_else(|_| quote_it("is too large a number"));
    }
    if typed_elsewhere(s) {
        return quote_it("may be read as a number, a date, a null or a yes or no");
    }
    Ok(Yaml::Str(s.to_string()))
}

/// Text that some YAML reader takes as something else: a null, a yes or no (YAML 1.1), a capitalised boolean, or a
/// number in any of YAML's forms (octal, hex, a leading `+` or zero, a float, `1_000`, `1:30`, a date).
fn typed_elsewhere(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    let words = ["null", "~", "yes", "no", "on", "off", "y", "n", "true", "false", ".inf", "-.inf", "+.inf", ".nan"];
    if words.contains(&lower.as_str()) {
        return true;
    }
    let b = s.as_bytes();
    let numeric_start = b[0].is_ascii_digit()
        || (matches!(b[0], b'-' | b'+' | b'.') && b.len() > 1 && (b[1].is_ascii_digit() || b[1] == b'.'));
    numeric_start && s.bytes().all(|c| c.is_ascii_hexdigit() || b"+-._:xXoO".contains(&c))
}

/// A list or mapping in brackets, on one line.
struct Flow<'a> {
    s: &'a str,
    at: usize,
    no: usize,
}

impl Flow<'_> {
    fn space(&mut self) {
        while self.s[self.at..].starts_with(' ') {
            self.at += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.s.as_bytes().get(self.at).copied()
    }

    fn missing(&self) -> String {
        format!(
            "line {}: a value is missing in the brackets (each closes on its own line, with no trailing comma)",
            self.no
        )
    }

    fn value(&mut self, depth: usize) -> Result<Yaml, String> {
        if depth > MAX_DEPTH {
            return Err(format!("line {}: nested more than {MAX_DEPTH} deep", self.no));
        }
        self.space();
        match self.peek() {
            Some(b'[') => self.list(depth),
            Some(b'{') => self.map(depth),
            Some(b'"' | b'\'') => {
                let (s, used) = quoted(&self.s[self.at..], self.no)?;
                self.at += used;
                Ok(Yaml::Str(s))
            }
            None | Some(b']' | b'}' | b',') => Err(self.missing()),
            Some(_) => {
                let no = self.no;
                plain(self.scalar(false), no)
            }
        }
    }

    /// Plain text up to `,`, `]` or `}` (and, for a key, up to its `:`), without the spaces around it.
    fn scalar(&mut self, key: bool) -> &str {
        let start = self.at;
        let b = self.s.as_bytes();
        while let Some(&c) = b.get(self.at) {
            let colon = c == b':' && matches!(b.get(self.at + 1), None | Some(b' ' | b',' | b']' | b'}'));
            if matches!(c, b',' | b']' | b'}') || (key && colon) {
                break;
            }
            self.at += 1;
        }
        self.s[start..self.at].trim_end()
    }

    fn list(&mut self, depth: usize) -> Result<Yaml, String> {
        self.at += 1;
        let mut items = Vec::new();
        self.space();
        if self.peek() == Some(b']') {
            self.at += 1;
            return Ok(Yaml::List(items));
        }
        loop {
            items.push(self.value(depth + 1)?);
            self.space();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b']') => {
                    self.at += 1;
                    return Ok(Yaml::List(items));
                }
                _ => return Err(format!("line {}: a [ list must close with ] on the same line", self.no)),
            }
        }
    }

    fn map(&mut self, depth: usize) -> Result<Yaml, String> {
        self.at += 1;
        let mut entries: Vec<(String, Yaml)> = Vec::new();
        self.space();
        if self.peek() == Some(b'}') {
            self.at += 1;
            return Ok(Yaml::Map(entries));
        }
        loop {
            self.space();
            let key = match self.peek() {
                Some(b'"' | b'\'') => {
                    let (k, used) = quoted(&self.s[self.at..], self.no)?;
                    self.at += used;
                    k
                }
                Some(b'[' | b'{' | b'}' | b',' | b':') | None => return Err(self.missing()),
                Some(_) => self.scalar(true).to_string(),
            };
            self.space();
            if self.peek() != Some(b':') || key.is_empty() {
                return Err(format!("line {}: expected `name: value` in the braces", self.no));
            }
            self.at += 1;
            if entries.iter().any(|(k, _)| *k == key) {
                return Err(format!("line {}: {key} is given twice", self.no));
            }
            let v = self.value(depth + 1)?;
            entries.push((key, v));
            self.space();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b'}') => {
                    self.at += 1;
                    return Ok(Yaml::Map(entries));
                }
                _ => return Err(format!("line {}: a {{ mapping must close with }} on the same line", self.no)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &str) -> Yaml {
        Yaml::Str(v.into())
    }

    fn map(entries: &[(&str, Yaml)]) -> Yaml {
        Yaml::Map(entries.iter().map(|(k, v)| (k.to_string(), v.clone())).collect())
    }

    #[test]
    fn a_profile_shaped_file_reads_as_its_author_wrote_it() {
        let text = "# a comment\n---\nid: x  # after a value\ndisplay_name: \"X: the one\"\ncount: 443\nneg: -2\n\
                    on_off: true\nempty: []\nlist:\n  - a\n  - 'it''s'\nsame_indent:\n- /usr/bin/git\n- \"**\"\n\
                    endpoints:\n  - host: a.example.com\n    rules:\n      - allow: { method: GET, path: \"**\" }\n\
                      \n  - host: b.example.com\n    deep:\n      k: v\nflow: [/a, \"/b c\", /usr/lib/x/@y/**]\n";
        let want = map(&[
            ("id", s("x")),
            ("display_name", s("X: the one")),
            ("count", Yaml::Int(443)),
            ("neg", Yaml::Int(-2)),
            ("on_off", Yaml::Bool(true)),
            ("empty", Yaml::List(vec![])),
            ("list", Yaml::List(vec![s("a"), s("it's")])),
            ("same_indent", Yaml::List(vec![s("/usr/bin/git"), s("**")])),
            (
                "endpoints",
                Yaml::List(vec![
                    map(&[
                        ("host", s("a.example.com")),
                        ("rules", Yaml::List(vec![map(&[("allow", map(&[("method", s("GET")), ("path", s("**"))]))])])),
                    ]),
                    map(&[("host", s("b.example.com")), ("deep", map(&[("k", s("v"))]))]),
                ]),
            ),
            ("flow", Yaml::List(vec![s("/a"), s("/b c"), s("/usr/lib/x/@y/**")])),
        ]);
        assert_eq!(parse(text).unwrap(), want);
        assert_eq!(parse("a: \"q\\\"\\u00e9\\n\"\n").unwrap(), map(&[("a", s("q\"\u{e9}\n"))]));
        assert_eq!(parse("a: it's # fine\n").unwrap(), map(&[("a", s("it's"))]));
    }

    #[test]
    fn what_this_reader_does_not_take_is_refused_by_line() {
        for (text, line, why) in [
            ("a: 1\na: 2\n", 2, "given twice"),
            ("a: { b: 1, b: 2 }\n", 1, "given twice"),
            ("a: &x 1\n", 1, "anchor"),
            ("a: *x\n", 1, "anchor"),
            ("a: !tag x\n", 1, "anchor"),
            ("a: |\n  text\n", 1, "block text"),
            ("a: >\n  text\n", 1, "block text"),
            ("a: [x,\n  y]\n", 1, "close"),
            ("a: [x, z,]\n", 1, "missing"),
            ("a: \"open\n", 1, "close on the same line"),
            ("a: 1\n---\nb: 2\n", 2, "one document"),
            ("a:\n\t- x\n", 2, "tab"),
            ("a: yes\n", 1, "yes or no"),
            ("a: No\n", 1, "yes or no"),
            ("a: null\n", 1, "null"),
            ("a: ~\n", 1, "null"),
            ("a: True\n", 1, "yes or no"),
            ("a: 1.5\n", 1, "number"),
            ("a: 0755\n", 1, "number"),
            ("a: 0x1f\n", 1, "number"),
            ("a: +1\n", 1, "number"),
            ("a: 2026-12-01\n", 1, "date"),
            ("a: 1_000\n", 1, "number"),
            ("a: b: c\n", 1, "more than one value"),
            ("a:\n", 1, "has no value"),
            ("a: 1\n  b: 2\n", 2, "indented more"),
            ("  a: 1\n", 1, "indented"),
            ("a: \"\\x41\"\n", 1, "escape"),
            ("a: 99999999999999999999\n", 1, "too large"),
            ("- - x\n", 1, "list inside a list"),
            ("? a\n", 1, "plain name"),
        ] {
            let e = parse(text).unwrap_err();
            assert!(e.starts_with(&format!("line {line}: ")) && e.contains(why), "{text:?}: {e}");
        }
        assert_eq!(parse("# only a comment\n").unwrap_err(), "the file holds nothing");
        // Never a panic: a value of only another kind of space, or a carriage return inside a line, is refused.
        for text in ["a: [ \u{a0} ]\n", "a: [\u{2003}]\n", "a: { b: \u{a0} }\n", "a: [\r]\n", "a: x\ry\n"] {
            let e = parse(text).unwrap_err();
            assert!(e.starts_with("line 1: ") && (e.contains("missing") || e.contains("control")), "{text:?}: {e}");
        }
        assert_eq!(parse("a: \"1.5\"\nb: '10.0.0.1'\n").unwrap(), map(&[("a", s("1.5")), ("b", s("10.0.0.1"))]));
    }

    #[test]
    fn nesting_past_the_limit_is_refused() {
        let mut text = String::new();
        for d in 0..=MAX_DEPTH + 1 {
            text.push_str(&format!("{}k{d}:\n", "  ".repeat(d)));
        }
        text.push_str(&format!("{}v: 1\n", "  ".repeat(MAX_DEPTH + 2)));
        assert!(parse(&text).unwrap_err().contains("nested more than"));
        let deep = format!("a: {}{}\n", "[".repeat(MAX_DEPTH + 2), "]".repeat(MAX_DEPTH + 2));
        assert!(parse(&deep).unwrap_err().contains("nested more than"));
    }
}
