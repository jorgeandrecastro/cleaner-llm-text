// Copyright (C) 2026 Jorge Andre Castro
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 2 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.

#![deny(missing_docs)]
#![forbid(unsafe_code)]

//! # Cleaner LLM Text
//!
//! `cleaner_llm_text` is a lightweight library with no external dependencies
//! and no `unsafe` code, designed to validate, clean, and normalize plain text
//! or HTML before adding it to an LLM's context.
//!
//! It has two goals:
//!
//! * **Security**: size limits (DoS protection), strict UTF-8, and removal of
//!   invisible or directional characters ("Trojan Source", "ASCII smuggling"
//!   via *Unicode Tags*, zero-width characters, BOM, etc.).
//! * **Token savings**: removal of HTML markup, scripts, and styles, plus
//!   whitespace and line-break normalization.
//!
//! ## Exemple rapide
//!
//! ```
//! use cleaner_llm_text::{clean_bytes, sanitizer::SanitizeOptions};
//!
//! let cleaned = clean_bytes(b"Hello\0 World", 1024, &SanitizeOptions::default())?;
//! assert_eq!(cleaned.content(), "Hello World");
//! # Ok::<(), cleaner_llm_text::input::InputError>(())
//! ```

/// Module for ingesting raw payloads, validating their size, and decoding them.
pub mod input {
    use crate::PipelineStep;
    use std::fmt;
    use std::str;

    /// Errors that can occur while validating an input payload.
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum InputError {
        /// The payload exceeds the maximum allowed size (DoS protection).
        PayloadTooLarge {
            /// Actual payload size, in bytes.
            size: usize,
            /// Maximum allowed size, in bytes.
            max: usize,
        },
        /// The byte sequence is not valid UTF-8.
        InvalidUtf8 {
            /// Length, in bytes, of the valid prefix before the first error.
            valid_up_to: usize,
        },
    }

    impl fmt::Display for InputError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::PayloadTooLarge { size, max } => write!(
                    f,
                    "payload too large: {size} bytes (maximum allowed: {max})"
                ),
                Self::InvalidUtf8 { valid_up_to } => write!(
                    f,
                    "invalid UTF-8: first error after {valid_up_to} valid bytes"
                ),
            }
        }
    }

    impl std::error::Error for InputError {}

    /// Recommended default maximum payload size (1 MiB).
    pub const DEFAULT_MAX_SIZE: usize = 1024 * 1024;

    /// Wraps a raw payload whose size has been validated.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct RawPayload<'a> {
        data: &'a [u8],
    }

    impl<'a> RawPayload<'a> {
        /// Creates a new payload and immediately checks its size.
        ///
        /// # Errors
        ///
        /// Returns [`InputError::PayloadTooLarge`] if `data.len() > max_size`.
        pub fn new(data: &'a [u8], max_size: usize) -> Result<Self, InputError> {
            if data.len() > max_size {
                return Err(InputError::PayloadTooLarge {
                    size: data.len(),
                    max: max_size,
                });
            }
            Ok(Self { data })
        }

        /// Payload size in bytes.
        #[must_use]
        pub fn len(&self) -> usize {
            self.data.len()
        }

        /// Returns whether the payload is empty.
        #[must_use]
        pub fn is_empty(&self) -> bool {
            self.data.is_empty()
        }

        /// Provides read-only access to the raw bytes.
        #[must_use]
        pub fn as_bytes(&self) -> &'a [u8] {
            self.data
        }

        /// Validates that the payload is UTF-8 and returns a borrowed `&str`
        /// without copying.
        ///
        /// # Errors
        ///
        /// Returns [`InputError::InvalidUtf8`] if the encoding is invalid.
        pub fn validate_and_decode(&self) -> Result<&'a str, InputError> {
            str::from_utf8(self.data).map_err(|e| InputError::InvalidUtf8 {
                valid_up_to: e.valid_up_to(),
            })
        }
    }

    /// Pipeline step that validates the size and then decodes bytes into a `String`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Ingest {
        max_size: usize,
    }

    impl Ingest {
        /// Creates an ingestion step with the given maximum size.
        #[must_use]
        pub fn new(max_size: usize) -> Self {
            Self { max_size }
        }
    }

    impl Default for Ingest {
        fn default() -> Self {
            Self::new(DEFAULT_MAX_SIZE)
        }
    }

    impl PipelineStep for Ingest {
        type Input = Vec<u8>;
        type Output = String;
        type Error = InputError;

        fn execute(&self, input: Self::Input) -> Result<Self::Output, Self::Error> {
            if input.len() > self.max_size {
                return Err(InputError::PayloadTooLarge {
                    size: input.len(),
                    max: self.max_size,
                });
            }
            String::from_utf8(input).map_err(|e| InputError::InvalidUtf8 {
                valid_up_to: e.utf8_error().valid_up_to(),
            })
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn payload_size_limit() {
            let payload = RawPayload::new(b"Hello, world!", 5);
            assert_eq!(
                payload,
                Err(InputError::PayloadTooLarge { size: 13, max: 5 })
            );
        }

        #[test]
        fn payload_at_limit_is_accepted() {
            assert!(RawPayload::new(b"12345", 5).is_ok());
        }

        #[test]
        fn valid_utf8() {
            let payload = RawPayload::new(b"Valid UTF-8", 100).unwrap();
            assert_eq!(payload.validate_and_decode(), Ok("Valid UTF-8"));
            assert_eq!(payload.len(), 11);
            assert!(!payload.is_empty());
        }

        #[test]
        fn invalid_utf8_reports_position() {
            let payload = RawPayload::new(&[b'a', b'b', 0xFF, b'c'], 100).unwrap();
            assert_eq!(
                payload.validate_and_decode(),
                Err(InputError::InvalidUtf8 { valid_up_to: 2 })
            );
        }

        #[test]
        fn ingest_step() {
            let step = Ingest::new(8);
            assert_eq!(step.execute(b"abc".to_vec()), Ok("abc".to_owned()));
            assert!(matches!(
                step.execute(vec![b'x'; 9]),
                Err(InputError::PayloadTooLarge { .. })
            ));
            assert!(matches!(
                step.execute(vec![0xC3]),
                Err(InputError::InvalidUtf8 { valid_up_to: 0 })
            ));
        }

        #[test]
        fn error_display_is_informative() {
            let msg = InputError::PayloadTooLarge { size: 10, max: 5 }.to_string();
            assert!(msg.contains("10") && msg.contains('5'));
        }
    }
}

/// Module for cleaning text and estimating the number of tokens.
pub mod sanitizer {
    use crate::PipelineStep;
    use std::convert::Infallible;
    use std::fmt;

    /// Cleaning options. Start with the default constructor and use the
    /// `with_*` methods to adjust them.
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[non_exhaustive]
    pub struct SanitizeOptions {
        strip_html: bool,
        collapse_whitespace: bool,
        max_blank_lines: usize,
        trim: bool,
    }

    impl Default for SanitizeOptions {
        fn default() -> Self {
            Self {
                strip_html: false,
                collapse_whitespace: true,
                max_blank_lines: 1,
                trim: true,
            }
        }
    }

    impl SanitizeOptions {
        /// Preset for HTML input (markup removal enabled).
        #[must_use]
        pub fn for_html() -> Self {
            Self::default().with_strip_html(true)
        }

        /// Enables or disables removal of tags, comments, `<script>`, and
        /// `<style>` content, as well as decoding of common HTML entities.
        #[must_use]
        pub fn with_strip_html(mut self, value: bool) -> Self {
            self.strip_html = value;
            self
        }

        /// Collapses runs of whitespace into a single space and removes
        /// trailing whitespace from lines. Disable to preserve indentation (e.g. code).
        #[must_use]
        pub fn with_collapse_whitespace(mut self, value: bool) -> Self {
            self.collapse_whitespace = value;
            self
        }

        /// Maximum number of consecutive blank lines to keep.
        #[must_use]
        pub fn with_max_blank_lines(mut self, value: usize) -> Self {
            self.max_blank_lines = value;
            self
        }

        /// Trims whitespace and line breaks from the beginning and end of the text.
        #[must_use]
        pub fn with_trim(mut self, value: bool) -> Self {
            self.trim = value;
            self
        }
    }

    fn is_unsafe(c: char) -> bool {
        c.is_control()
            || matches!(
                c,
                '\u{00AD}'
                | '\u{061C}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{E0000}'..='\u{E007F}'
            )
    }

    fn filter_chars(input: &str) -> (String, usize) {
        let mut out = String::with_capacity(input.len());
        let mut removed = 0usize;
        let mut chars = input.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    out.push('\n');
                }
                '\n' | '\u{0085}' | '\u{2028}' | '\u{2029}' => out.push('\n'),
                '\t' => out.push('\t'),
                '\u{000B}' | '\u{000C}' => out.push(' '),
                c if is_unsafe(c) => removed += 1,
                c => out.push(c),
            }
        }
        (out, removed)
    }

    fn normalize_lines(text: &str, opts: &SanitizeOptions) -> String {
        let mut out = String::with_capacity(text.len());
        let mut line_buf = String::new();
        let mut blank_run = 0usize;
        let mut first = true;

        for line in text.split('\n') {
            line_buf.clear();
            if opts.collapse_whitespace {
                let mut prev_space = true;
                for c in line.chars() {
                    if c.is_whitespace() {
                        if !prev_space {
                            line_buf.push(' ');
                            prev_space = true;
                        }
                    } else {
                        line_buf.push(c);
                        prev_space = false;
                    }
                }
            } else {
                line_buf.push_str(line);
            }

            let trimmed = line_buf.trim_end();
            if trimmed.is_empty() {
                blank_run += 1;
                if blank_run > opts.max_blank_lines {
                    continue;
                }
            } else {
                blank_run = 0;
            }
            if !first {
                out.push('\n');
            }
            first = false;
            out.push_str(trimmed);
        }

        if opts.trim {
            let t = out.trim();
            if t.len() != out.len() {
                out = t.to_owned();
            }
        }
        out
    }

    const BLOCK_TAGS: &[&str] = &[
        "br", "p", "div", "li", "ul", "ol", "tr", "table", "h1", "h2", "h3", "h4", "h5", "h6",
        "section", "article", "header", "footer", "blockquote", "pre", "hr", "nav", "aside",
        "form", "dl", "dt", "dd", "figure", "figcaption", "main",
    ];

    fn find_ci(haystack: &str, needle_lower: &str) -> Option<usize> {
        let n = needle_lower.as_bytes();
        haystack
            .as_bytes()
            .windows(n.len())
            .position(|w| w.eq_ignore_ascii_case(n))
    }

    fn find_tag_end(tag: &str) -> Option<usize> {
        let mut quote: Option<u8> = None;
        for (i, b) in tag.bytes().enumerate() {
            match (quote, b) {
                (Some(q), b) if b == q => quote = None,
                (Some(_), _) => {}
                (None, b'"' | b'\'') => quote = Some(b),
                (None, b'>') => return Some(i),
                _ => {}
            }
        }
        tag.find('>')
    }

    fn strip_html(input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        let mut rest = input;

        while let Some(pos) = rest.find('<') {
            out.push_str(&rest[..pos]);
            let after = &rest[pos..];

            if let Some(body) = after.strip_prefix("<!--") {
                rest = body.find("-->").map_or("", |end| &body[end + 3..]);
                continue;
            }

            let is_tag_start = after[1..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || matches!(c, '/' | '!' | '?'));
            let end = if is_tag_start { find_tag_end(after) } else { None };

            let Some(end) = end else {
                out.push('<');
                rest = &after[1..];
                continue;
            };

            let closing = after.as_bytes().get(1) == Some(&b'/');
            let name_start = if closing { 2 } else { 1 };
            let name: String = after[name_start..]
                .chars()
                .take_while(char::is_ascii_alphanumeric)
                .map(|c| c.to_ascii_lowercase())
                .collect();
            rest = &after[end + 1..];

            if !closing && (name == "script" || name == "style") {
                let close = format!("</{name}");
                rest = match find_ci(rest, &close) {
                    Some(i) => {
                        let tail = &rest[i..];
                        tail.find('>').map_or("", |e| &tail[e + 1..])
                    }
                    None => "",
                };
                out.push(' ');
            } else if BLOCK_TAGS.contains(&name.as_str()) {
                out.push('\n');
            } else if name == "td" || name == "th" {
                out.push(' ');
            }
        }
        out.push_str(rest);
        out
    }

    fn decode_entity(name: &str) -> Option<char> {
        match name {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            "nbsp" => Some('\u{00A0}'),
            _ => {
                let num = name.strip_prefix('#')?;
                let code = match num.strip_prefix(|c| c == 'x' || c == 'X') {
                    Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                    None => num.parse::<u32>().ok()?,
                };
                char::from_u32(code)
            }
        }
    }

    fn decode_entities(input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        let mut rest = input;
        while let Some(pos) = rest.find('&') {
            out.push_str(&rest[..pos]);
            let after = &rest[pos + 1..];
            let decoded = after
                .char_indices()
                .take(12)
                .find(|&(_, c)| c == ';')
                .and_then(|(end, _)| decode_entity(&after[..end]).map(|ch| (ch, end)));
            match decoded {
                Some((ch, end)) => {
                    out.push(ch);
                    rest = &after[end + 1..];
                }
                None => {
                    out.push('&');
                    rest = after;
                }
            }
        }
        out.push_str(rest);
        out
    }

    /// Heuristic token-count estimate (about 4 ASCII characters per token and
    /// about 0.75 tokens per non-ASCII character). This does not replace the
    /// target model's tokenizer; it is useful for budgets and alerts.
    #[must_use]
    pub fn estimate_tokens(text: &str) -> usize {
        let (ascii, other) = text.chars().fold((0usize, 0usize), |(a, o), c| {
            if c.is_ascii() {
                (a + 1, o)
            } else {
                (a, o + 1)
            }
        });
        (ascii + 3 * other).div_ceil(4)
    }

    /// Represents text cleaned and optimized for an LLM.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct CleanText {
        content: String,
        token_estimate: usize,
        original_len: usize,
        removed_invisible: usize,
    }

    impl CleanText {
        /// Cleans `raw` with the default options.
        #[must_use]
        pub fn new(raw: &str) -> Self {
            Self::with_options(raw, &SanitizeOptions::default())
        }

        /// Cleans `raw` with the specified options.
        #[must_use]
        pub fn with_options(raw: &str, options: &SanitizeOptions) -> Self {
            let staged;
            let source = if options.strip_html {
                staged = decode_entities(&strip_html(raw));
                staged.as_str()
            } else {
                raw
            };

            let (filtered, removed_invisible) = filter_chars(source);
            let content = normalize_lines(&filtered, options);
            let token_estimate = estimate_tokens(&content);

            Self {
                content,
                token_estimate,
                original_len: raw.len(),
                removed_invisible,
            }
        }

        /// Returns the cleaned text content.
        #[must_use]
        pub fn content(&self) -> &str {
            &self.content
        }

        /// Consumes the value and returns the cleaned `String`.
        #[must_use]
        pub fn into_string(self) -> String {
            self.content
        }

        /// Returns the estimated number of tokens.
        #[must_use]
        pub fn token_estimate(&self) -> usize {
            self.token_estimate
        }

        /// Original input size, in bytes.
        #[must_use]
        pub fn original_len(&self) -> usize {
            self.original_len
        }

        /// Number of bytes saved compared to the input.
        #[must_use]
        pub fn bytes_saved(&self) -> usize {
            self.original_len.saturating_sub(self.content.len())
        }

        /// Number of control or invisible characters removed. A high value
        /// may indicate an injection or concealment attempt.
        #[must_use]
        pub fn removed_invisible(&self) -> usize {
            self.removed_invisible
        }
    }

    impl AsRef<str> for CleanText {
        fn as_ref(&self) -> &str {
            &self.content
        }
    }

    impl fmt::Display for CleanText {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(&self.content)
        }
    }

    /// Pipeline step that cleans a `String` into [`CleanText`].
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct Sanitizer {
        options: SanitizeOptions,
    }

    impl Sanitizer {
        /// Creates a cleaning step with the given options.
        #[must_use]
        pub fn new(options: SanitizeOptions) -> Self {
            Self { options }
        }
    }

    impl PipelineStep for Sanitizer {
        type Input = String;
        type Output = CleanText;
        type Error = Infallible;

        fn execute(&self, input: Self::Input) -> Result<Self::Output, Self::Error> {
            Ok(CleanText::with_options(&input, &self.options))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn removes_controls() {
            let cleaned = CleanText::new("Hello\u{0000} World!\n");
            assert_eq!(cleaned.content(), "Hello World!");
            assert_eq!(cleaned.removed_invisible(), 1);
        }

        #[test]
        fn removes_bidi_zero_width_and_tags() {
            let input = "a\u{202E}b\u{200B}c\u{FEFF}d\u{E0041}e";
            let cleaned = CleanText::new(input);
            assert_eq!(cleaned.content(), "abcde");
            assert_eq!(cleaned.removed_invisible(), 4);
        }

        #[test]
        fn normalizes_line_endings() {
            let cleaned = CleanText::new("a\r\nb\rc\u{2028}d");
            assert_eq!(cleaned.content(), "a\nb\nc\nd");
        }

        #[test]
        fn collapses_spaces_and_blank_lines() {
            let cleaned = CleanText::new("  a \t\u{00A0} b  \n\n\n\n c  ");
            assert_eq!(cleaned.content(), "a b\n\nc");
        }

        #[test]
        fn preserves_indentation_when_not_collapsing() {
            let opts = SanitizeOptions::default()
                .with_collapse_whitespace(false)
                .with_trim(false);
            let cleaned = CleanText::with_options("fn x() {\n    1\n}", &opts);
            assert_eq!(cleaned.content(), "fn x() {\n    1\n}");
        }

        #[test]
        fn strips_html_scripts_and_decodes_entities() {
            let html = "<p>Hello &amp; <b>world</b></p><script>alert(1)</script>after\
                        <!-- secret --><style>p{color:red}</style>";
            let cleaned = CleanText::with_options(html, &SanitizeOptions::for_html());
            assert_eq!(cleaned.content(), "Hello & world\nafter");
        }

        #[test]
        fn html_attributes_with_gt_are_handled() {
            let html = r#"<a title="a > b" href="x">link</a>"#;
            let cleaned = CleanText::with_options(html, &SanitizeOptions::for_html());
            assert_eq!(cleaned.content(), "link");
        }

        #[test]
        fn literal_less_than_is_preserved() {
            let cleaned = CleanText::with_options("if a < b and c <3", &SanitizeOptions::for_html());
            assert_eq!(cleaned.content(), "if a < b and c <3");
        }

        #[test]
        fn numeric_entities_are_decoded_then_sanitized() {
            let cleaned =
                CleanText::with_options("x&#65;&#x42;&#0;y &unknown; &", &SanitizeOptions::for_html());
            assert_eq!(cleaned.content(), "xABy &unknown; &");
        }

        #[test]
        fn unterminated_script_drops_remainder() {
            let cleaned =
                CleanText::with_options("ok<script>evil()", &SanitizeOptions::for_html());
            assert_eq!(cleaned.content(), "ok");
        }

        #[test]
        fn token_estimate_is_reasonable() {
            assert_eq!(estimate_tokens(""), 0);
            assert_eq!(estimate_tokens("abcd"), 1);
            assert!(estimate_tokens("日本語のテキスト") >= 6);
        }

        #[test]
        fn step_is_infallible() {
            let step = Sanitizer::default();
            let out = step.execute("a\0b".to_owned()).unwrap();
            assert_eq!(out.content(), "ab");
        }
    }
}

/// Generic trait defining a transformation pipeline step.
pub trait PipelineStep {
    /// Input data type.
    type Input;
    /// Output data type.
    type Output;
    /// Potential error type.
    type Error;

    /// Executes the transformation step.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if the step fails.
    fn execute(&self, input: Self::Input) -> Result<Self::Output, Self::Error>;
}

/// Complete pipeline: size validation, UTF-8 decoding, then cleaning.
///
/// # Errors
///
/// Returns [`input::InputError`] if the payload is too large or is not valid
/// UTF-8.
pub fn clean_bytes(
    data: &[u8],
    max_size: usize,
    options: &sanitizer::SanitizeOptions,
) -> Result<sanitizer::CleanText, input::InputError> {
    let text = input::RawPayload::new(data, max_size)?.validate_and_decode()?;
    Ok(sanitizer::CleanText::with_options(text, options))
}