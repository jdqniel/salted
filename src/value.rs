//! Decoding and encoding of SQL literals and Postgres COPY fields.

use std::ops::Range;

use crate::lexer::{Kind, StrKind};

/// A token stored as a span of a shared row buffer.
#[derive(Debug, Clone)]
pub struct Token {
    pub kind: Kind,
    pub span: Range<usize>,
}

/// One value of an INSERT row.
#[derive(Debug, PartialEq, Eq)]
pub enum Literal {
    Null,
    /// The `DEFAULT` keyword, which carries no data.
    Default,
    /// A string, plus the offset where a trailing `::type` cast starts.
    Text {
        value: Vec<u8>,
        cast: Option<usize>,
    },
    /// An unquoted number or boolean.
    Bare(Vec<u8>),
    /// An expression salted cannot evaluate.
    Unsupported,
}

pub fn parse_literal(tokens: &[Token], row: &[u8]) -> Literal {
    let tokens: Vec<&Token> = tokens.iter().filter(|t| t.kind != Kind::Space).collect();
    let (body, cast) = split_cast(&tokens);
    let raw = |t: &Token| &row[t.span.clone()];
    match body {
        [t] if t.kind == Kind::Word => {
            let word = raw(t);
            if word.eq_ignore_ascii_case(b"null") {
                Literal::Null
            } else if word.eq_ignore_ascii_case(b"default") {
                Literal::Default
            } else if word[0].is_ascii_digit()
                || word.eq_ignore_ascii_case(b"true")
                || word.eq_ignore_ascii_case(b"false")
            {
                Literal::Bare(word.to_vec())
            } else {
                Literal::Unsupported
            }
        }
        [sign, t]
            if matches!(sign.kind, Kind::Punct(b'-' | b'+'))
                && t.kind == Kind::Word
                && raw(t)[0].is_ascii_digit() =>
        {
            Literal::Bare([raw(sign), raw(t)].concat())
        }
        _ => match eval(body, row) {
            Some(value) => Literal::Text { value, cast },
            None => Literal::Unsupported,
        },
    }
}

/// Splits `'x'::type` into the literal and the offset of its cast.
fn split_cast<'a, 'b>(tokens: &'a [&'b Token]) -> (&'a [&'b Token], Option<usize>) {
    let colon = |t: &Token| t.kind == Kind::Punct(b':');
    match tokens {
        [_, a, b, ..] if colon(a) && colon(b) => (&tokens[..1], Some(a.span.start)),
        _ => (tokens, None),
    }
}

/// Evaluates string literals and the `replace()`, `char()` and `unistr()` calls that
/// `sqlite3 .dump` wraps around text with control characters.
fn eval(tokens: &[&Token], row: &[u8]) -> Option<Vec<u8>> {
    match tokens {
        [t] => {
            let raw = &row[t.span.clone()];
            match t.kind {
                Kind::Str(StrKind::Plain) => Some(unquote(raw)),
                Kind::Str(StrKind::Escape) => Some(unescape_string(raw)),
                Kind::Str(StrKind::Hex) => unhex(&raw[2..raw.len() - 1]),
                _ => None,
            }
        }
        [name, open, args @ .., close]
            if name.kind == Kind::Word
                && open.kind == Kind::Punct(b'(')
                && close.kind == Kind::Punct(b')') =>
        {
            let name = row[name.span.clone()].to_ascii_lowercase();
            let args = split_args(args);
            match (name.as_slice(), args.as_slice()) {
                (b"replace", [text, from, to]) => {
                    let (text, from, to) = (eval(text, row)?, eval(from, row)?, eval(to, row)?);
                    Some(replace(&text, &from, &to))
                }
                (b"char", [[code]]) => {
                    let code = std::str::from_utf8(&row[code.span.clone()]).ok()?;
                    let ch = char::from_u32(code.parse().ok()?)?;
                    Some(ch.to_string().into_bytes())
                }
                (b"unistr", [text]) => unistr(&eval(text, row)?),
                _ => None,
            }
        }
        _ => None,
    }
}

fn split_args<'a, 'b>(tokens: &'a [&'b Token]) -> Vec<&'a [&'b Token]> {
    let mut depth = 0;
    tokens
        .split(|t| {
            match t.kind {
                Kind::Punct(b'(') => depth += 1,
                Kind::Punct(b')') => depth -= 1,
                _ => {}
            }
            depth == 0 && t.kind == Kind::Punct(b',')
        })
        .collect()
}

fn replace(text: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    if from.is_empty() {
        return text.to_vec();
    }
    let mut out = Vec::with_capacity(text.len());
    let mut last = 0;
    for at in memchr::memmem::find_iter(text, from) {
        out.extend_from_slice(&text[last..at]);
        out.extend_from_slice(to);
        last = at + from.len();
    }
    out.extend_from_slice(&text[last..]);
    out
}

fn unistr(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        if text[i] != b'\\' {
            out.push(text[i]);
            i += 1;
            continue;
        }
        let (skip, digits) = match *text.get(i + 1)? {
            b'\\' => {
                out.push(b'\\');
                i += 2;
                continue;
            }
            b'u' => (2, 4),
            b'U' => (2, 8),
            b'+' => (2, 6),
            _ => (1, 4),
        };
        let hex = std::str::from_utf8(text.get(i + skip..i + skip + digits)?).ok()?;
        let ch = char::from_u32(u32::from_str_radix(hex, 16).ok()?)?;
        out.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes());
        i += skip + digits;
    }
    Some(out)
}

fn unhex(hex: &[u8]) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 {
        return None;
    }
    hex.chunks(2)
        .map(|pair| Some(hex_digit(pair[0])? << 4 | hex_digit(pair[1])?))
        .collect()
}

fn hex_digit(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}

/// Removes the surrounding quotes of a string or identifier and undoubles inner ones.
pub fn unquote(raw: &[u8]) -> Vec<u8> {
    let quote = raw[raw.len() - 1];
    let mut out = Vec::with_capacity(raw.len());
    let mut bytes = raw[1..raw.len() - 1].iter();
    while let Some(b) = bytes.next() {
        out.push(*b);
        if *b == quote {
            bytes.next();
        }
    }
    out
}

fn unescape_string(raw: &[u8]) -> Vec<u8> {
    let start = if raw[0] == b'\'' { 1 } else { 2 };
    let body = &raw[start..raw.len() - 1];
    let mut out = Vec::with_capacity(body.len());
    let mut i = 0;
    while i < body.len() {
        match body[i] {
            b'\'' => {
                out.push(b'\'');
                i += 2;
            }
            b'\\' => i += unescape(&body[i..], true, &mut out),
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    out
}

/// Decodes the backslash escape at the start of `s`; returns how many bytes it used.
fn unescape(s: &[u8], unicode: bool, out: &mut Vec<u8>) -> usize {
    let Some(&code) = s.get(1) else {
        out.push(b'\\');
        return 1;
    };
    let digits = |from: usize, max: usize, radix: u32| {
        let len = s[from..]
            .iter()
            .take(max)
            .take_while(|b| (**b as char).is_digit(radix))
            .count();
        let value = s[from..from + len].iter().fold(0u32, |acc, b| {
            acc.wrapping_mul(radix) + (*b as char).to_digit(radix).unwrap_or(0)
        });
        (len, value)
    };
    match code {
        b'b' => out.push(0x08),
        b'f' => out.push(0x0c),
        b'n' => out.push(b'\n'),
        b'r' => out.push(b'\r'),
        b't' => out.push(b'\t'),
        b'v' => out.push(0x0b),
        b'0'..=b'7' => {
            let (len, value) = digits(1, 3, 8);
            out.push(value as u8);
            return 1 + len;
        }
        b'x' => {
            let (len, value) = digits(2, 2, 16);
            out.push(if len == 0 { b'x' } else { value as u8 });
            return 2 + len;
        }
        b'u' | b'U' if unicode => {
            let (len, value) = digits(2, if code == b'u' { 4 } else { 8 }, 16);
            let ch = char::from_u32(value).unwrap_or(char::REPLACEMENT_CHARACTER);
            out.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes());
            return 2 + len;
        }
        other => out.push(other),
    }
    2
}

/// Appends `value` as a quoted SQL string.
pub fn quote_into(value: &[u8], backslash_strings: bool, out: &mut Vec<u8>) {
    out.push(b'\'');
    for b in value {
        if *b == b'\'' || (backslash_strings && *b == b'\\') {
            out.push(*b);
        }
        out.push(*b);
    }
    out.push(b'\'');
}

/// Decodes a COPY text field; `None` is NULL.
pub fn copy_decode(field: &[u8]) -> Option<Vec<u8>> {
    if field == b"\\N" {
        return None;
    }
    let mut out = Vec::with_capacity(field.len());
    let mut i = 0;
    while i < field.len() {
        if field[i] == b'\\' {
            i += unescape(&field[i..], false, &mut out);
        } else {
            out.push(field[i]);
            i += 1;
        }
    }
    Some(out)
}

/// Appends `value` as a COPY text field.
pub fn copy_encode_into(value: &[u8], out: &mut Vec<u8>) {
    for b in value {
        let code = match b {
            0x08 => b'b',
            0x0c => b'f',
            b'\n' => b'n',
            b'\r' => b'r',
            b'\t' => b't',
            0x0b => b'v',
            b'\\' => b'\\',
            _ => {
                out.push(*b);
                continue;
            }
        };
        out.extend_from_slice(&[b'\\', code]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lexer::Lexer;

    fn parse(sql: &str) -> Literal {
        let mut lexer = Lexer::new(sql.as_bytes());
        let (mut row, mut tokens) = (Vec::new(), Vec::new());
        loop {
            let start = row.len();
            match lexer.next(&mut row).unwrap() {
                Kind::Eof => return parse_literal(&tokens, &row),
                kind => tokens.push(Token {
                    kind,
                    span: start..row.len(),
                }),
            }
        }
    }

    fn text(sql: &str) -> String {
        match parse(sql) {
            Literal::Text { value, .. } => String::from_utf8(value).unwrap(),
            other => panic!("{sql}: {other:?}"),
        }
    }

    #[test]
    fn copy_fields_round_trip() {
        let value = b"tab\t nl\n cr\r back\\slash \\N \x08\x0b\x0c";
        let mut field = Vec::new();
        copy_encode_into(value, &mut field);
        assert!(!field.contains(&b'\t') && !field.contains(&b'\n'));
        assert_eq!(copy_decode(&field).unwrap(), value);
    }

    #[test]
    fn copy_null_is_not_an_escaped_backslash_n() {
        assert_eq!(copy_decode(b"\\N"), None);
        assert_eq!(copy_decode(b"\\\\N").unwrap(), b"\\N");
        assert_eq!(copy_decode(b"").unwrap(), b"");
        assert_eq!(copy_decode(b"\\101\\x42").unwrap(), b"AB");
    }

    #[test]
    fn literals() {
        assert_eq!(parse(" null "), Literal::Null);
        assert_eq!(parse("DEFAULT"), Literal::Default);
        assert_eq!(parse("-1.5e-3"), Literal::Bare(b"-1.5e-3".to_vec()));
        assert_eq!(text("'it''s'"), "it's");
        assert_eq!(text(r"E'a\'b\n\u00e9'"), "a'b\né");
        assert_eq!(text("X'4142'"), "AB");
        assert_eq!(parse("lower('A')"), Literal::Unsupported);
        assert_eq!(parse("'a' || 'b'"), Literal::Unsupported);
    }

    #[test]
    fn casts_keep_their_offset() {
        assert_eq!(
            parse("'{}'::jsonb"),
            Literal::Text {
                value: b"{}".to_vec(),
                cast: Some(4)
            }
        );
    }

    #[test]
    fn sqlite_control_character_wrappers() {
        assert_eq!(
            text(r"replace(replace('a\r\nb','\r',char(13)),'\n',char(10))"),
            "a\r\nb"
        );
        assert_eq!(text(r"unistr('a\u000ab\\c')"), "a\nb\\c");
    }
}
