//! Streaming SQL tokenizer. It holds one token at a time, never a whole statement.

use std::io::{self, Read};

use memchr::{memchr_iter, memchr2, memchr3};

const CHUNK: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrKind {
    /// `'...'` with `''` as the only escape.
    Plain,
    /// `E'...'`, or any string when `standard_conforming_strings` is off.
    Escape,
    /// `X'...'`
    Hex,
    /// `B'...'` and `U&'...'`: recognized so they are skipped, never decoded.
    Opaque,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Eof,
    /// Whitespace and comments.
    Space,
    /// Unquoted identifiers, keywords and numbers.
    Word,
    /// `"ident"`, `` `ident` `` or `[ident]`.
    QuotedIdent,
    Str(StrKind),
    /// `$tag$...$tag$`
    Dollar,
    Punct(u8),
}

pub struct Lexer<R> {
    inner: R,
    /// Unread input is `buf[pos..end]`.
    buf: Vec<u8>,
    pos: usize,
    end: usize,
    eof: bool,
    lines: u64,
    /// SQLite syntax: `[ident]`, no dollar quoting, no nested comments.
    pub sqlite: bool,
    /// Plain strings use backslash escapes (`standard_conforming_strings = off`).
    pub backslash_strings: bool,
}

impl<R: Read> Lexer<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            buf: vec![0; 2 * CHUNK],
            pos: 0,
            end: 0,
            eof: false,
            lines: 1,
            sqlite: false,
            backslash_strings: false,
        }
    }

    /// 1-based line of the next unread byte.
    pub fn line(&self) -> u64 {
        self.lines + memchr_iter(b'\n', &self.buf[..self.pos]).count() as u64
    }

    fn fill(&mut self) -> io::Result<bool> {
        if self.eof {
            return Ok(false);
        }
        self.lines += memchr_iter(b'\n', &self.buf[..self.pos]).count() as u64;
        self.buf.copy_within(self.pos..self.end, 0);
        self.end -= self.pos;
        self.pos = 0;
        if self.end == self.buf.len() {
            self.buf.resize(self.end + CHUNK, 0);
        }
        let read = loop {
            match self.inner.read(&mut self.buf[self.end..]) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                other => break other?,
            }
        };
        self.end += read;
        self.eof = read == 0;
        Ok(!self.eof)
    }

    pub fn peek(&mut self, ahead: usize) -> io::Result<Option<u8>> {
        while self.pos + ahead >= self.end {
            if !self.fill()? {
                return Ok(None);
            }
        }
        Ok(Some(self.buf[self.pos + ahead]))
    }

    pub fn starts_with(&mut self, prefix: &[u8]) -> io::Result<bool> {
        for (i, byte) in prefix.iter().enumerate() {
            if self.peek(i)? != Some(*byte) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Moves `n` already peeked bytes to `out`.
    pub fn take(&mut self, n: usize, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
    }

    fn take_while(&mut self, out: &mut Vec<u8>, pred: impl Fn(u8) -> bool) -> io::Result<()> {
        loop {
            let rest = &self.buf[self.pos..self.end];
            let n = rest.iter().position(|b| !pred(*b)).unwrap_or(rest.len());
            let hit = n < rest.len();
            self.take(n, out);
            if hit || !self.fill()? {
                return Ok(());
            }
        }
    }

    /// Moves bytes through the first of up to three needles; `None` at end of input.
    fn take_through(&mut self, needles: [u8; 3], out: &mut Vec<u8>) -> io::Result<Option<u8>> {
        let [a, b, c] = needles;
        loop {
            let rest = &self.buf[self.pos..self.end];
            let found = if b == c {
                memchr2(a, b, rest)
            } else {
                memchr3(a, b, c, rest)
            };
            if let Some(i) = found {
                let hit = rest[i];
                self.take(i + 1, out);
                return Ok(Some(hit));
            }
            self.take(rest.len(), out);
            if !self.fill()? {
                return Ok(None);
            }
        }
    }

    /// Appends the rest of the line, including its `\n`. Returns false at end of input.
    pub fn read_line(&mut self, out: &mut Vec<u8>) -> io::Result<bool> {
        let before = out.len();
        self.take_through([b'\n'; 3], out)?;
        Ok(out.len() > before)
    }

    /// Appends the next token to `out` and returns its kind.
    pub fn next(&mut self, out: &mut Vec<u8>) -> io::Result<Kind> {
        let Some(first) = self.peek(0)? else {
            return Ok(Kind::Eof);
        };
        match first {
            b if b.is_ascii_whitespace() || b == 0x0b => {
                self.take_while(out, |b| b.is_ascii_whitespace() || b == 0x0b)?;
                Ok(Kind::Space)
            }
            b'-' if self.peek(1)? == Some(b'-') => {
                self.read_line(out)?;
                Ok(Kind::Space)
            }
            b'/' if self.peek(1)? == Some(b'*') => self.block_comment(out),
            b'\'' => {
                let kind = if self.backslash_strings {
                    StrKind::Escape
                } else {
                    StrKind::Plain
                };
                self.quoted(0, b'\'', kind == StrKind::Escape, out)?;
                Ok(Kind::Str(kind))
            }
            b'"' | b'`' => {
                self.quoted(0, first, false, out)?;
                Ok(Kind::QuotedIdent)
            }
            b'[' if self.sqlite => {
                self.take_through([b']'; 3], out)?
                    .ok_or_else(|| truncated("identifier"))?;
                Ok(Kind::QuotedIdent)
            }
            b'$' if !self.sqlite => self.dollar(out),
            b if is_word(b) => self.word(first, out),
            b => {
                self.take(1, out);
                Ok(Kind::Punct(b))
            }
        }
    }

    fn word(&mut self, first: u8, out: &mut Vec<u8>) -> io::Result<Kind> {
        let second = self.peek(1)?;
        if second == Some(b'\'') {
            let kind = match first.to_ascii_uppercase() {
                b'E' => Some(StrKind::Escape),
                b'X' => Some(StrKind::Hex),
                b'B' => Some(StrKind::Opaque),
                _ => None,
            };
            if let Some(kind) = kind {
                self.quoted(1, b'\'', kind == StrKind::Escape, out)?;
                return Ok(Kind::Str(kind));
            }
        }
        if first.eq_ignore_ascii_case(&b'u') && second == Some(b'&') && self.peek(2)? == Some(b'\'')
        {
            self.quoted(2, b'\'', false, out)?;
            return Ok(Kind::Str(StrKind::Opaque));
        }
        if first.is_ascii_digit() {
            let start = out.len();
            loop {
                self.take_while(out, |b| is_word(b) || b == b'.')?;
                let word = &out[start..];
                let exponent = matches!(word.last(), Some(b'e' | b'E'))
                    && !word.starts_with(b"0x")
                    && !word.starts_with(b"0X");
                if exponent && matches!(self.peek(0)?, Some(b'+' | b'-')) {
                    self.take(1, out);
                } else {
                    return Ok(Kind::Word);
                }
            }
        }
        self.take_while(out, is_word)?;
        Ok(Kind::Word)
    }

    /// Takes a quoted token. `prefix` bytes come before the opening quote; a doubled
    /// quote is an escape.
    fn quoted(
        &mut self,
        prefix: usize,
        quote: u8,
        backslash: bool,
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        self.take(prefix + 1, out);
        let other = if backslash { b'\\' } else { quote };
        loop {
            let hit = self
                .take_through([quote, other, other], out)?
                .ok_or_else(|| truncated("quoted string"))?;
            let escaped = hit != quote || self.peek(0)? == Some(quote);
            if !escaped {
                return Ok(());
            }
            if self.peek(0)?.is_none() {
                return Err(truncated("quoted string"));
            }
            self.take(1, out);
        }
    }

    fn block_comment(&mut self, out: &mut Vec<u8>) -> io::Result<Kind> {
        self.take(2, out);
        let mut depth = 1;
        while depth > 0 {
            let hit = self
                .take_through(*b"*//", out)?
                .ok_or_else(|| truncated("comment"))?;
            if hit == b'*' && self.peek(0)? == Some(b'/') {
                self.take(1, out);
                depth -= 1;
            } else if hit == b'/' && !self.sqlite && self.peek(0)? == Some(b'*') {
                self.take(1, out);
                depth += 1;
            }
        }
        Ok(Kind::Space)
    }

    fn dollar(&mut self, out: &mut Vec<u8>) -> io::Result<Kind> {
        let mut len = 1;
        loop {
            match self.peek(len)? {
                Some(b'$') => break,
                Some(b) if is_word(b) && !(len == 1 && b.is_ascii_digit()) => len += 1,
                _ => {
                    self.take(1, out);
                    return Ok(Kind::Punct(b'$'));
                }
            }
        }
        let start = out.len();
        self.take(len + 1, out);
        let tag = out[start..].to_vec();
        let body = out.len();
        loop {
            self.take_through([b'$'; 3], out)?
                .ok_or_else(|| truncated("dollar-quoted string"))?;
            if out[body..].ends_with(&tag) {
                return Ok(Kind::Dollar);
            }
        }
    }
}

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80
}

fn truncated(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        format!("input ends inside a {what}; the dump looks truncated"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lex(sql: &str, sqlite: bool) -> Vec<(Kind, String)> {
        let mut lexer = Lexer::new(sql.as_bytes());
        lexer.sqlite = sqlite;
        let mut tokens = Vec::new();
        loop {
            let mut raw = Vec::new();
            match lexer.next(&mut raw).unwrap() {
                Kind::Eof => return tokens,
                Kind::Space => {}
                kind => tokens.push((kind, String::from_utf8(raw).unwrap())),
            }
        }
    }

    #[test]
    fn strings_keep_their_escapes() {
        let tokens = lex(r"'it''s' E'a\'b' 'c:\' X'00ff'", false);
        let raw: Vec<_> = tokens.iter().map(|t| t.1.as_str()).collect();
        assert_eq!(raw, ["'it''s'", r"E'a\'b'", r"'c:\'", "X'00ff'"]);
        assert_eq!(tokens[1].0, Kind::Str(StrKind::Escape));
    }

    #[test]
    fn dollar_quotes_comments_and_numbers() {
        let tokens = lex(
            "$fn$ a; $x$ 'b $fn$ /* a /* b; */ c */ -1.5e-10 -- ; '\n$1",
            false,
        );
        let raw: Vec<_> = tokens.iter().map(|t| t.1.as_str()).collect();
        assert_eq!(raw, ["$fn$ a; $x$ 'b $fn$", "-", "1.5e-10", "$", "1"]);
    }

    #[test]
    fn brackets_are_identifiers_only_in_sqlite() {
        assert_eq!(lex("[a b]", true)[0].0, Kind::QuotedIdent);
        assert_eq!(lex("[a b]", false)[0].0, Kind::Punct(b'['));
    }

    #[test]
    fn truncated_strings_are_errors() {
        for sql in ["'abc", r"E'abc\", "$$abc", "/* abc", "\"abc"] {
            let mut lexer = Lexer::new(sql.as_bytes());
            assert!(lexer.next(&mut Vec::new()).is_err(), "{sql}");
        }
    }
}
