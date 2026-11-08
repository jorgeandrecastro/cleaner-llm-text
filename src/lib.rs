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
//! `cleaner_llm_text` est une bibliothèque légère, sans dépendance externe et
//! sans code `unsafe`, conçue pour valider, nettoyer et normaliser du texte
//! brut ou HTML avant de l'injecter dans le contexte d'un LLM.
//!
//! Elle vise deux objectifs :
//!
//! * **Sécurité** : limite de taille (anti-DoS), UTF-8 strict, suppression des
//!   caractères invisibles ou de direction (« Trojan Source », « ASCII
//!   smuggling » via les caractères *Unicode Tags*, zéro-width, BOM, etc.).
//! * **Économie de tokens** : suppression du balisage HTML, des scripts et
//!   styles, normalisation des espaces et des sauts de ligne.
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

/// Module gérant l'ingestion, la validation de taille et l'encodage du payload brut.
pub mod input {
    use crate::PipelineStep;
    use std::fmt;
    use std::str;

    /// Erreurs possibles lors de la validation du payload d'entrée.
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum InputError {
        /// Le payload dépasse la taille maximale autorisée (protection DoS).
        PayloadTooLarge {
            /// Taille réelle du payload, en octets.
            size: usize,
            /// Taille maximale autorisée, en octets.
            max: usize,
        },
        /// La séquence d'octets n'est pas un encodage UTF-8 valide.
        InvalidUtf8 {
            /// Longueur (en octets) du préfixe valide avant la première erreur.
            valid_up_to: usize,
        },
    }

    impl fmt::Display for InputError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::PayloadTooLarge { size, max } => write!(
                    f,
                    "payload trop volumineux : {size} octets (maximum autorisé : {max})"
                ),
                Self::InvalidUtf8 { valid_up_to } => write!(
                    f,
                    "UTF-8 invalide : première erreur après {valid_up_to} octets valides"
                ),
            }
        }
    }

    impl std::error::Error for InputError {}

    /// Taille maximale par défaut recommandée pour un payload (1 Mio).
    pub const DEFAULT_MAX_SIZE: usize = 1024 * 1024;

    /// Encapsule un payload brut dont la taille a été validée.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct RawPayload<'a> {
        data: &'a [u8],
    }

    impl<'a> RawPayload<'a> {
        /// Crée un nouveau payload en vérifiant immédiatement sa taille.
        ///
        /// # Errors
        ///
        /// Retourne [`InputError::PayloadTooLarge`] si `data.len() > max_size`.
        pub fn new(data: &'a [u8], max_size: usize) -> Result<Self, InputError> {
            if data.len() > max_size {
                return Err(InputError::PayloadTooLarge {
                    size: data.len(),
                    max: max_size,
                });
            }
            Ok(Self { data })
        }

        /// Taille du payload en octets.
        #[must_use]
        pub fn len(&self) -> usize {
            self.data.len()
        }

        /// Indique si le payload est vide.
        #[must_use]
        pub fn is_empty(&self) -> bool {
            self.data.is_empty()
        }

        /// Accès en lecture seule aux octets bruts.
        #[must_use]
        pub fn as_bytes(&self) -> &'a [u8] {
            self.data
        }

        /// Valide que le payload est en UTF-8 et retourne une tranche `&str`
        /// sans copie.
        ///
        /// # Errors
        ///
        /// Retourne [`InputError::InvalidUtf8`] si l'encodage est invalide.
        pub fn validate_and_decode(&self) -> Result<&'a str, InputError> {
            str::from_utf8(self.data).map_err(|e| InputError::InvalidUtf8 {
                valid_up_to: e.valid_up_to(),
            })
        }
    }

    /// Étape de pipeline : valide la taille puis décode des octets en `String`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Ingest {
        max_size: usize,
    }

    impl Ingest {
        /// Crée une étape d'ingestion avec une taille maximale donnée.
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

/// Module gérant le nettoyage du texte et l'estimation du nombre de tokens.
pub mod sanitizer {
    use crate::PipelineStep;
    use std::convert::Infallible;
    use std::fmt;

    /// Options de nettoyage. Utiliser le constructeur par défaut puis les
    /// méthodes `with_*` pour les ajuster.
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
        /// Préréglage pour une entrée HTML (retrait du balisage activé).
        #[must_use]
        pub fn for_html() -> Self {
            Self::default().with_strip_html(true)
        }

        /// Active ou désactive le retrait des balises, commentaires, `<script>`
        /// et `<style>`, ainsi que le décodage des entités HTML courantes.
        #[must_use]
        pub fn with_strip_html(mut self, value: bool) -> Self {
            self.strip_html = value;
            self
        }

        /// Compacte les suites d'espaces en un seul espace et supprime les
        /// espaces en fin de ligne. Désactiver pour préserver l'indentation (code).
        #[must_use]
        pub fn with_collapse_whitespace(mut self, value: bool) -> Self {
            self.collapse_whitespace = value;
            self
        }

        /// Nombre maximal de lignes vides consécutives conservées.
        #[must_use]
        pub fn with_max_blank_lines(mut self, value: usize) -> Self {
            self.max_blank_lines = value;
            self
        }

        /// Supprime les espaces et sauts de ligne en début et fin de texte.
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

    /// Estimation heuristique du nombre de tokens (≈ 4 caractères ASCII par
    /// token, ≈ 0,75 token par caractère non ASCII). Ne remplace pas le
    /// tokenizer du modèle cible : utile pour des budgets et des alertes.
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

    /// Représente le texte nettoyé et optimisé pour un LLM.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct CleanText {
        content: String,
        token_estimate: usize,
        original_len: usize,
        removed_invisible: usize,
    }

    impl CleanText {
        /// Nettoie `raw` avec les options par défaut.
        #[must_use]
        pub fn new(raw: &str) -> Self {
            Self::with_options(raw, &SanitizeOptions::default())
        }

        /// Nettoie `raw` avec des options explicites.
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

        /// Retourne le contenu textuel nettoyé.
        #[must_use]
        pub fn content(&self) -> &str {
            &self.content
        }

        /// Consomme l'objet et retourne la `String` nettoyée.
        #[must_use]
        pub fn into_string(self) -> String {
            self.content
        }

        /// Retourne l'estimation du nombre de tokens.
        #[must_use]
        pub fn token_estimate(&self) -> usize {
            self.token_estimate
        }

        /// Taille de l'entrée d'origine, en octets.
        #[must_use]
        pub fn original_len(&self) -> usize {
            self.original_len
        }

        /// Nombre d'octets économisés par rapport à l'entrée.
        #[must_use]
        pub fn bytes_saved(&self) -> usize {
            self.original_len.saturating_sub(self.content.len())
        }

        /// Nombre de caractères de contrôle ou invisibles supprimés. Une valeur
        /// élevée peut signaler une tentative d'injection ou de dissimulation.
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

    /// Étape de pipeline : nettoie une `String` en [`CleanText`].
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct Sanitizer {
        options: SanitizeOptions,
    }

    impl Sanitizer {
        /// Crée une étape de nettoyage avec les options données.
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

/// Trait générique définissant une étape de pipeline de transformation.
pub trait PipelineStep {
    /// Type de la donnée en entrée.
    type Input;
    /// Type de la donnée en sortie.
    type Output;
    /// Type de l'erreur potentielle.
    type Error;

    /// Exécute l'étape de transformation.
    ///
    /// # Errors
    ///
    /// Retourne `Self::Error` si l'étape échoue.
    fn execute(&self, input: Self::Input) -> Result<Self::Output, Self::Error>;
}

/// Pipeline complet : validation de taille, décodage UTF-8, puis nettoyage.
///
/// # Errors
///
/// Retourne une [`input::InputError`] si le payload est trop grand ou n'est
/// pas de l'UTF-8 valide.
pub fn clean_bytes(
    data: &[u8],
    max_size: usize,
    options: &sanitizer::SanitizeOptions,
) -> Result<sanitizer::CleanText, input::InputError> {
    let text = input::RawPayload::new(data, max_size)?.validate_and_decode()?;
    Ok(sanitizer::CleanText::with_options(text, options))
}