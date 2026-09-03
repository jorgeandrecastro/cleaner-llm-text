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
//! `cleaner_llm_text` est une bibliothèque ultra-légère et sécurisée en Rust
//! conçue pour nettoyer, valider et normaliser du texte brut ou HTML avant
//! de l'injecter dans le contexte d'un LLM, réduisant ainsi la consommation de tokens.

/// Module gérant l'ingestion, la validation de taille et l'encodage du payload brut.
pub mod input {
    use std::str;

    /// Erreurs possibles lors de la validation du payload d'entrée.
    #[derive(Debug, PartialEq, Eq)]
    pub enum InputError {
        /// Le payload dépasse la taille maximale autorisée (protection DoS).
        PayloadTooLarge,
        /// La séquence d'octets n'est pas un encodage UTF-8 valide.
        InvalidUtf8,
    }

    /// Encapsule un payload brut avec une limite de taille stricte.
    #[derive(Debug, PartialEq, Eq)]
    pub struct RawPayload<'a> {
        data: &'a [u8],
        _max_size: usize,
    }

    impl<'a> RawPayload<'a> {
        /// Crée un nouveau payload en vérifiant immédiatement sa taille.
        pub fn new(data: &'a [u8], max_size: usize) -> Result<Self, InputError> {
            if data.len() > max_size {
                return Err(InputError::PayloadTooLarge);
            }
            Ok(Self { data, _max_size: max_size })
        }

        /// Valide que le payload est en UTF-8 et retourne une tranche de référence `&str`.
        pub fn validate_and_decode(&self) -> Result<&'a str, InputError> {
            str::from_utf8(self.data).map_err(|_| InputError::InvalidUtf8)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn test_payload_size_limit() {
            let data = b"Hello, world!";
            let payload = RawPayload::new(data, 5);
            assert_eq!(payload, Err(InputError::PayloadTooLarge));
        }

        #[test]
        fn test_valid_utf8() {
            let data = b"Valid UTF-8";
            let payload = RawPayload::new(data, 100).unwrap();
            assert_eq!(payload.validate_and_decode(), Ok("Valid UTF-8"));
        }
    }
}

/// Module gérant le nettoyage du texte et l'estimation du nombre de tokens.
pub mod sanitizer {
    /// Représente le texte nettoyé et optimisé pour un LLM.
    pub struct CleanText {
        content: String,
        token_estimate: usize,
    }

    impl CleanText {
        /// Nettoie le texte brut ou HTML de base en supprimant les caractères de contrôle
        /// et en estimant le nombre de tokens.
        pub fn new(raw_html: &str) -> Self {
            let sanitized = raw_html
                .chars()
                .filter(|c| !c.is_control() || *c == '\n')
                .collect::<String>();

            let token_estimate = sanitized.split_whitespace().count() * 4 / 3;

            Self {
                content: sanitized,
                token_estimate,
            }
        }

        /// Retourne le contenu textuel nettoyé.
        pub fn content(&self) -> &str {
            &self.content
        }

        /// Retourne l'estimation du nombre de tokens.
        pub fn token_estimate(&self) -> usize {
            self.token_estimate
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn test_sanitization_removes_controls() {
            let input = "Hello\u{0000} World!\n";
            let cleaned = CleanText::new(input);
            assert_eq!(cleaned.content(), "Hello World!\n");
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
    fn execute(&self, input: Self::Input) -> Result<Self::Output, Self::Error>;
}