//! Deterministic, salted value transformers.

use anyhow::{Context, Result};
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::Sha256;

use crate::config::{JsonRule, Kind, NamePart, Rule};

const FIRST_NAMES: [&str; 64] = [
    "Ada", "Alan", "Alba", "Amir", "Ana", "Anton", "Aria", "Bruno", "Carla", "Chen", "Clara",
    "Dana", "Diego", "Elena", "Elias", "Emma", "Erik", "Eva", "Farah", "Felix", "Gina", "Hana",
    "Hugo", "Ines", "Iris", "Ivan", "Jada", "James", "Jonas", "Julia", "Kai", "Karim", "Kira",
    "Lara", "Leo", "Lina", "Lucas", "Maya", "Mateo", "Mila", "Nadia", "Nico", "Nina", "Noah",
    "Nora", "Olga", "Omar", "Oscar", "Paula", "Pedro", "Priya", "Quinn", "Rafa", "Rosa", "Samir",
    "Sara", "Sofia", "Tara", "Theo", "Tomas", "Uma", "Vera", "Yara", "Zoe",
];

const LAST_NAMES: [&str; 64] = [
    "Abbott", "Acosta", "Adler", "Bauer", "Becker", "Blake", "Brooks", "Castro", "Chavez", "Cohen",
    "Cruz", "Dalton", "Diaz", "Duarte", "Ellis", "Farrell", "Fischer", "Flores", "Foster",
    "Garcia", "Grant", "Haddad", "Hansen", "Hayes", "Ibarra", "Ito", "Jensen", "Kapoor", "Keller",
    "Khan", "Kim", "Lang", "Larsen", "Lopez", "Marsh", "Mendez", "Meyer", "Molina", "Moreno",
    "Nakano", "Navarro", "Novak", "Okafor", "Olsen", "Ortega", "Park", "Patel", "Perez", "Quist",
    "Ramos", "Reyes", "Rivera", "Rossi", "Santos", "Sato", "Silva", "Singh", "Soto", "Torres",
    "Vargas", "Vega", "Weber", "Wolf", "Young",
];

#[derive(Debug, PartialEq, Eq)]
pub enum Output {
    /// Leave the original value untouched.
    Keep,
    Null,
    Text(Vec<u8>),
}

pub struct Transformer {
    mac: Hmac<Sha256>,
}

impl Transformer {
    pub fn new(salt: &[u8]) -> Self {
        Self {
            mac: Hmac::new_from_slice(salt).expect("HMAC accepts keys of any length"),
        }
    }

    /// Transforms one value; `None` is SQL NULL. The result depends only on the salt, the
    /// transformer and the value, never on the table or column, so JOINs keep working.
    pub fn apply(&self, rule: &Rule, value: Option<&[u8]>) -> Result<Output> {
        if value.is_none() && rule.preserve_null {
            return Ok(Output::Keep);
        }
        let input = value.unwrap_or_default();
        let text = match &rule.kind {
            Kind::Keep => return Ok(Output::Keep),
            Kind::Null => return Ok(Output::Null),
            Kind::Json(rules) => return self.json(rules, value),
            Kind::Redact { value } => value.clone(),
            Kind::Email => {
                let digest = self.digest("email", input);
                format!("user_{}@example.invalid", hex(&digest[..8]))
            }
            Kind::Phone => {
                // +999 is an unassigned country code, so these never reach a real person.
                let number = number(&self.digest("phone", input)) % 1_000_000_000_000;
                let digits_only = !input.is_empty() && input.iter().all(u8::is_ascii_digit);
                let plus = if digits_only { "" } else { "+" };
                format!("{plus}999{number:012}")
            }
            Kind::Name { part, unique } => {
                let digest = self.digest("name", input);
                let first = FIRST_NAMES[digest[0] as usize % FIRST_NAMES.len()];
                let last = LAST_NAMES[digest[1] as usize % LAST_NAMES.len()];
                let name = match part {
                    NamePart::Full => format!("{first} {last}"),
                    NamePart::First => first.to_owned(),
                    NamePart::Last => last.to_owned(),
                };
                if *unique {
                    format!("{name} {}", hex(&digest[2..8]))
                } else {
                    name
                }
            }
            Kind::Hash { length } => {
                let mut digest = hex(&self.digest("hash", input));
                digest.truncate(*length);
                digest
            }
            Kind::Uuid => {
                let mut id = self.digest("uuid", input);
                id[6] = id[6] & 0x0f | 0x40;
                id[8] = id[8] & 0x3f | 0x80;
                let h = hex(&id[..16]);
                format!(
                    "{}-{}-{}-{}-{}",
                    &h[..8],
                    &h[8..12],
                    &h[12..16],
                    &h[16..20],
                    &h[20..]
                )
            }
            Kind::Ip => {
                let n = number(&self.digest("ip", input));
                let net = ["192.0.2", "198.51.100"][(n % 2) as usize];
                format!("{net}.{}", 1 + (n / 2) % 254)
            }
        };
        Ok(Output::Text(text.into_bytes()))
    }

    fn digest(&self, domain: &str, value: &[u8]) -> [u8; 32] {
        let mut mac = self.mac.clone();
        mac.update(domain.as_bytes());
        mac.update(&[0]);
        mac.update(value);
        mac.finalize().into_bytes().into()
    }

    fn json(&self, rules: &[JsonRule], value: Option<&[u8]>) -> Result<Output> {
        let Some(value) = value.filter(|v| !v.trim_ascii().is_empty()) else {
            return Ok(Output::Keep);
        };
        // serde_json errors carry a position, never the offending content.
        let mut doc: Value = serde_json::from_slice(value).context("value is not valid JSON")?;
        self.walk(&mut doc, rules, &mut Vec::new())?;
        Ok(Output::Text(serde_json::to_vec(&doc)?))
    }

    fn walk<'a>(
        &self,
        node: &'a mut Value,
        rules: &[JsonRule],
        path: &mut Vec<&'a str>,
    ) -> Result<()> {
        match node {
            Value::Array(items) => {
                for item in items {
                    self.walk(item, rules, path)?;
                }
            }
            Value::Object(map) => {
                for (key, child) in map.iter_mut() {
                    path.push(key);
                    match rules.iter().find(|r| r.path.matches(path)) {
                        Some(found) => self.scrub_node(child, &found.rule)?,
                        None => self.walk(child, rules, path)?,
                    }
                    path.pop();
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Transforms a matched node. Containers are scrubbed leaf by leaf, except by `redact`
    /// and `null`, which replace them whole.
    fn scrub_node(&self, node: &mut Value, rule: &Rule) -> Result<()> {
        let replaces_whole = matches!(rule.kind, Kind::Redact { .. } | Kind::Null);
        let output = match node {
            Value::Array(items) if !replaces_whole => {
                return items.iter_mut().try_for_each(|v| self.scrub_node(v, rule));
            }
            Value::Object(map) if !replaces_whole => {
                return map
                    .iter_mut()
                    .try_for_each(|(_, v)| self.scrub_node(v, rule));
            }
            Value::Null => self.apply(rule, None)?,
            Value::String(text) => self.apply(rule, Some(text.as_bytes()))?,
            ref other => self.apply(rule, Some(other.to_string().as_bytes()))?,
        };
        match output {
            Output::Keep => {}
            Output::Null => *node = Value::Null,
            Output::Text(text) => *node = Value::String(String::from_utf8(text)?),
        }
        Ok(())
    }
}

fn number(digest: &[u8; 32]) -> u64 {
    digest[..8].iter().fold(0, |acc, b| acc << 8 | *b as u64)
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|b| [DIGITS[(b >> 4) as usize], DIGITS[(b & 15) as usize]])
        .map(char::from)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn rule(toml: &str) -> Rule {
        let config = Config::parse(&format!("[columns]\nc = {toml}")).unwrap();
        config.global("c").unwrap().as_ref().clone()
    }

    fn run(salt: &str, toml: &str, value: Option<&str>) -> String {
        let t = Transformer::new(salt.as_bytes());
        match t.apply(&rule(toml), value.map(str::as_bytes)).unwrap() {
            Output::Text(text) => String::from_utf8(text).unwrap(),
            Output::Null => "<null>".into(),
            Output::Keep => "<keep>".into(),
        }
    }

    #[test]
    fn deterministic_per_salt() {
        for kind in ["email", "phone", "hash", "uuid"] {
            let toml = format!("{kind:?}");
            let a = run("one", &toml, Some("ada@corp.com"));
            assert_eq!(a, run("one", &toml, Some("ada@corp.com")), "{kind}");
            assert_ne!(a, run("two", &toml, Some("ada@corp.com")), "{kind}");
            assert_ne!(a, run("one", &toml, Some("bob@corp.com")), "{kind}");
        }
    }

    #[test]
    fn output_shapes() {
        let email = run("s", "'email'", Some("a@b.c"));
        assert!(email.starts_with("user_") && email.ends_with("@example.invalid"));

        let phone = run("s", "'phone'", Some("+1 (555) 123"));
        assert!(phone.starts_with("+999") && phone.len() == 16);
        let digits = run("s", "'phone'", Some("5551234567"));
        assert!(digits.len() == 15 && digits.bytes().all(|b| b.is_ascii_digit()));

        let uuid = run("s", "'uuid'", Some("x"));
        assert_eq!(uuid.len(), 36);
        assert_eq!(&uuid[14..15], "4");
        assert!("89ab".contains(&uuid[19..20]));

        let ip = run("s", "'ip'", Some("10.1.2.3"));
        assert!(ip.starts_with("192.0.2.") || ip.starts_with("198.51.100."));

        assert_eq!(run("s", "'redact'", Some("x")), "[REDACTED]");
        assert_eq!(run("s", "'null'", Some("x")), "<null>");
        assert_eq!(
            run("s", "{ type = 'hash', length = 10 }", Some("x")).len(),
            10
        );
        assert_eq!(run("s", "'name'", Some("x")).split(' ').count(), 2);
        let unique = run("s", "{ type = 'name', unique = true }", Some("x"));
        assert_eq!(unique.split(' ').count(), 3);
    }

    #[test]
    fn nulls_survive_unless_configured() {
        assert_eq!(run("s", "'email'", None), "<keep>");
        assert_eq!(
            run("s", "{ type = 'redact', preserve_null = false }", None),
            "[REDACTED]"
        );
    }

    #[test]
    fn json_bare_keys_match_at_any_depth() {
        let out = run(
            "s",
            "{ type = 'json', keys = ['ssn'] }",
            Some(r#"{"ssn":1,"a":[{"ssn":"2","n":1.10}],"b":{"ssn":null}}"#),
        );
        assert_eq!(
            out,
            r#"{"ssn":"[REDACTED]","a":[{"ssn":"[REDACTED]","n":1.10}],"b":{"ssn":null}}"#
        );
    }

    #[test]
    fn json_paths_are_anchored_and_cross_arrays() {
        let out = run(
            "s",
            "{ type = 'json', keys = ['$.id', 'contacts.phone', 'x.*.k'] }",
            Some(
                r#"{"id":1,"o":{"id":2},"contacts":[{"phone":"5"}],"phone":"6","x":{"y":{"k":7}}}"#,
            ),
        );
        assert_eq!(
            out,
            r#"{"id":"[REDACTED]","o":{"id":2},"contacts":[{"phone":"[REDACTED]"}],"phone":"6","x":{"y":{"k":"[REDACTED]"}}}"#
        );
    }

    #[test]
    fn json_values_match_plain_columns() {
        let email = run("s", "'email'", Some("a@b.c"));
        let toml = "{ type = 'json', keys = { emails = 'email', gone = 'null' } }";
        let out = run(
            "s",
            toml,
            Some(r#"{"emails":["a@b.c",{"w":"a@b.c"}],"gone":{"a":1}}"#),
        );
        assert_eq!(
            out,
            format!(r#"{{"emails":["{email}",{{"w":"{email}"}}],"gone":null}}"#)
        );
    }

    #[test]
    fn invalid_json_is_an_error_without_the_value() {
        let t = Transformer::new(b"s");
        let rule = rule("{ type = 'json', keys = ['a'] }");
        let err = t.apply(&rule, Some(b"{secret")).unwrap_err();
        assert!(!format!("{err:#}").contains("secret"));
        assert_eq!(t.apply(&rule, Some(b"")).unwrap(), Output::Keep);
    }
}
