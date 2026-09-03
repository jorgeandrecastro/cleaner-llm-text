# cleaner-llm-text

[![Crates.io](https://img.shields.io/crates/v/cleaner-llm-text.svg)](https://crates.io/crates/cleaner-llm-text)
[![Downloads](https://img.shields.io/crates/d/cleaner-llm-text.svg)](https://crates.io/crates/cleaner-llm-text)
[![docs.rs](https://docs.rs/cleaner-llm-text/badge.svg)](https://docs.rs/cleaner-llm-text)
[![License](https://img.shields.io/crates/l/cleaner-llm-text.svg)](LICENSE)

Bibliothèque ultra-légère et sécurisée de nettoyage, normalisation et préparation de texte brut ou HTML pour les contextes LLM. Deux modules complémentaires pour valider les entrées et éliminer le bruit avant l'inférence.

## Les modules clés

| Module | Rôle | Configuration / Sécurité |
|---|---|---|
| `input` | Ingestion, validation de la taille max et décodage UTF-8 | Protection anti-DoS via limite stricte de payload |
| `sanitizer` | Nettoyage des caractères de contrôle et normalisation sémantique | Éradication des caractères invisibles, préservation des retours à la ligne |

## Installation

```toml
[dependencies]
cleaner-llm-text = "0.1"
```

Aucune dépendance externe : la bibliothèque repose uniquement sur std.

## Utilisation

### Pipeline d'ingestion et de nettoyage
```Rust

use cleaner_llm_text::input::RawPayload;
use cleaner_llm_text::sanitizer::CleanText;

fn main() {
    let raw_data = "Hello World! Ceci est un texte brut avec \u{0000}des caracteres de controle.".as_bytes();
    
    // 1. Validation de la taille et de l'encodage (max 1024 octets)
    let payload = RawPayload::new(raw_data, 1024).expect("Payload invalide ou trop grand");
    let decoded_text = payload.validate_and_decode().expect("Erreur d'encodage UTF-8");

    // 2. Nettoyage et préparation pour le LLM
    let cleaned = CleanText::new(decoded_text);

    println!("Texte nettoyé : {}", cleaned.content());
    println!("Estimation des tokens : {}", cleaned.token_estimate());
}
```


## Exemple complet
```Bash

cargo run --example cleaning_flow
```

## Historique des versions

    0.1.0 : Version initiale : module input pour la sécurité de l'ingestion et module sanitizer pour le nettoyage et l'estimation des tokens.

## License
GPL-2.0-or-later
Copyright (C) 2026 Jorge Andre Castro