//! Mentions of the ellmender in posts, and the options that can follow one:
//! `@ellmender grant=0123456789ab`, or in general `@ellmender key=value;key=value`.
//!
//! Options are one word, separated from the mention by nothing but white space, so that other text
//! is hardly ever taken for them. What does look like options has to be right: a mistake is reported
//! rather than ignored, as it could otherwise spend another funder's money.

use std::sync::OnceLock;

use anyhow::{bail, ensure, Result};
use regex::Regex;

/// Fewest characters of a grant id that select a grant.
const MIN_GRANT_CHARS: usize = 8;

/// What a requester chose. A new option needs a field here and a case in [`Options::set`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// The start of a grant's id, or all of it, in lower case.
    pub grant: Option<String>,
}

/// The ends of all mentions of `handle` (e.g. `@ellmender`) as a whole word, case-insensitively.
fn ends(body: &str, handle: &str) -> Vec<usize> {
    let (body, handle) = (body.to_ascii_lowercase(), handle.to_ascii_lowercase());
    let word = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    body.match_indices(&handle)
        .map(|(i, _)| (i, i + handle.len()))
        .filter(|&(start, end)| {
            let before = body[..start].chars().next_back();
            let after = body[end..].chars().next();
            !before.is_some_and(|c| word(c) || c == '@' || c == '.') && !after.is_some_and(word)
        })
        .map(|(_, end)| end)
        .collect()
}

/// Whether `body` mentions `handle`.
pub fn mentions(body: &str, handle: &str) -> bool {
    !ends(body, handle).is_empty()
}

impl Options {
    /// The options after all mentions of `handle` in a post. Those in quoted lines are someone else's.
    pub fn parse(body: &str, handle: &str) -> Result<Options> {
        static WORD: OnceLock<Regex> = OnceLock::new();
        // Not `a==b`, which is code.
        let word = WORD.get_or_init(|| Regex::new(r"^\s+([A-Za-z][A-Za-z_-]*=(?:[^=\s]\S*)?)(?:\s|$)").expect("static regex"));
        let own: Vec<&str> = body.lines().map(|l| if l.trim_start().starts_with('>') { ">" } else { l }).collect();
        let own = own.join("\n");
        let mut options = Options::default();
        for end in ends(&own, handle) {
            let Some(found) = word.captures(&own[end..]) else { continue };
            // The end of a sentence, of code or of a list.
            let text = found[1].trim_end_matches([';', ',', '.', ':', '!', '?', ')', '`']);
            for option in text.split(';') {
                let Some((key, value)) = option.split_once('=') else {
                    bail!("I do not understand the options after your mention of me: they have the form `key=value;key=value`, without spaces");
                };
                options.set(&key.to_ascii_lowercase(), value)?;
            }
        }
        Ok(options)
    }

    fn set(&mut self, key: &str, value: &str) -> Result<()> {
        match key {
            "grant" => {
                let id = value.to_ascii_lowercase();
                ensure!(
                    id.len() >= MIN_GRANT_CHARS && id.chars().all(|c| c.is_ascii_hexdigit()),
                    "`grant=` needs the id of a grant, or at least its first {MIN_GRANT_CHARS} characters"
                );
                ensure!(self.grant.as_ref().is_none_or(|g| *g == id), "your post names more than one grant");
                self.grant = Some(id);
            }
            // Not quoted in the reply, because after a `;` it can be any text.
            _ => bail!(
                "I do not know one of the options after your mention of me; the only one is `grant`. If you did not mean to \
                 give options, put another word between the mention and the text with the `=`"
            ),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mention_detection() {
        assert!(mentions("@ellmender please fork", "@ellmender"));
        assert!(mentions("hey @Ellmender, thanks", "@ellmender"));
        assert!(mentions("(@ellmender)", "@ellmender"));
        assert!(!mentions("@ellmender-bot", "@ellmender"));
        assert!(!mentions("@ellmenders", "@ellmender"));
        assert!(!mentions("mail me@ellmender.org", "@ellmender"));
        assert!(!mentions("nothing here", "@ellmender"));
    }

    fn grant(body: &str) -> Result<Option<String>> {
        Options::parse(body, "@ellmender").map(|o| o.grant)
    }

    #[test]
    fn a_grant_can_follow_the_mention() {
        for body in [
            "@ellmender grant=0123456789ab",
            "@ellmender grant=0123456789ab please fix this",
            "Hi @Ellmender \t Grant=0123456789AB; please fix this",
            "Thanks!\r\n\r\n@ellmender\r\ngrant=0123456789ab\r\nPlease fix this",
            "`@ellmender grant=0123456789ab`",
            "(@ellmender grant=0123456789ab).",
            "@ellmender grant=0123456789ab, and again: @ellmender grant=0123456789ab",
            "> @ellmender grant=ffffffffffff\n\n@ellmender grant=0123456789ab",
        ] {
            assert_eq!(grant(body).unwrap().as_deref(), Some("0123456789ab"), "{body}");
        }
    }

    #[test]
    fn other_text_is_not_taken_for_options() {
        for body in [
            "@ellmender please fix this",
            "@ellmender",
            "@ellmender, grant=0123456789ab",
            "@ellmender: grant=0123456789ab",
            "@ellmender use grant=0123456789ab",
            "grant=0123456789ab @ellmender",
            "@ellmender-bot grant=0123456789ab",
            "@ellmender a==b is wrong",
            "@ellmender f(x=1) fails",
            "@ellmender https://example.org/?grant=0123456789ab",
            "> @ellmender grant=0123456789ab\n\n@ellmender please",
            "@ellmender\n> quoted\ngrant=0123456789ab",
        ] {
            assert_eq!(grant(body).unwrap(), None, "{body}");
        }
    }

    #[test]
    fn mistakes_in_options_are_reported() {
        for (body, problem) in [
            ("@ellmender grant=", "needs the id"),
            ("@ellmender grant=0123", "needs the id"),
            ("@ellmender grant=<0123456789ab>", "needs the id"),
            ("@ellmender grant=0123456789ab;machine=large", "do not know"),
            ("@ellmender grnat=0123456789ab", "do not know"),
            ("@ellmender grant=0123456789ab;please", "do not understand"),
            ("@ellmender grant=0123456789ab;grant=ba9876543210", "more than one"),
            ("@ellmender grant=0123456789ab @ellmender grant=ba9876543210", "more than one"),
        ] {
            let e = grant(body).unwrap_err().to_string();
            assert!(e.contains(problem), "{body}: {e}");
        }
    }
}
