# cleaner-llm-text

[![Crates.io](https://img.shields.io/crates/v/cleaner-llm-text.svg)](https://crates.io/crates/cleaner-llm-text)
[![Downloads](https://img.shields.io/crates/d/cleaner-llm-text.svg)](https://crates.io/crates/cleaner-llm-text)
[![docs.rs](https://docs.rs/cleaner-llm-text/badge.svg)](https://docs.rs/cleaner-llm-text)
[![License](https://img.shields.io/crates/l/cleaner-llm-text.svg)](LICENSE)

Bibliothèque légère, **sans dépendance** et **sans `unsafe`** pour valider, nettoyer et normaliser du texte brut ou HTML avant son injection dans le contexte d'un LLM : moins de tokens, moins de bruit, moins de risques.

## Fonctionnalités

| Module | Rôle | Sécurité / robustesse |
|---|---|---|
| `input` | Ingestion, limite de taille, décodage UTF-8 strict | Protection anti-DoS ; erreurs typées (`Display` + `std::error::Error`) avec taille et position de l'octet invalide |
| `sanitizer` | Nettoyage, retrait HTML, normalisation, estimation de tokens | Suppression des contrôles, caractères bidi, zéro-width, BOM et *Unicode Tags* (injection cachée) |
| `PipelineStep` | Trait pour composer des étapes | `Ingest` et `Sanitizer` fournis |

### Ce qui est nettoyé

- Caractères de contrôle (sauf `\n` et `\t`), fins de ligne `\r\n` / `\r` / `U+2028` normalisées en `\n`.
- Caractères invisibles ou de direction : `U+200B–200F`, `U+202A–202E`, `U+2060–2064`, `U+2066–2069`, `U+FEFF`, `U+00AD`, `U+E0000–E007F`, etc.
- Mode HTML : balises, commentaires, contenu de `<script>` et `<style>`, entités courantes (`&amp;`, `&#65;`, `&#x41;`…). Les blocs (`<p>`, `<div>`, `<br>`, `<li>`…) deviennent des sauts de ligne.
- Espaces compactés, lignes vides limitées, bords rognés (options configurables).

## Installation

```toml
[dependencies]
cleaner-llm-text = "0.2"
```

MSRV : Rust 1.74. Aucune dépendance externe : uniquement `std`.

## Utilisation

### Pipeline en une ligne

```rust
use cleaner_llm_text::{clean_bytes, sanitizer::SanitizeOptions};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let raw = "<p>Hello&nbsp;World ! Texte avec \u{0000}contrôles.</p>";

    // Limite 1 024 octets, entrée HTML.
    let cleaned = clean_bytes(raw.as_bytes(), 1024, &SanitizeOptions::for_html())?;

    println!("Texte nettoyé : {cleaned}");
    println!("Tokens estimés : {}", cleaned.token_estimate());
    println!("Caractères suspects supprimés : {}", cleaned.removed_invisible());
    Ok(())
}
```

### Étapes explicites

```rust
use cleaner_llm_text::input::{Ingest, DEFAULT_MAX_SIZE};
use cleaner_llm_text::sanitizer::Sanitizer;
use cleaner_llm_text::PipelineStep;

let text = Ingest::new(DEFAULT_MAX_SIZE).execute(b"Bonjour\r\n\r\n\r\nmonde".to_vec())?;
let clean = Sanitizer::default().execute(text)?;
assert_eq!(clean.content(), "Bonjour\n\nmonde");
# Ok::<(), cleaner_llm_text::input::InputError>(())
```

### Options

```rust
use cleaner_llm_text::sanitizer::{CleanText, SanitizeOptions};

// Préserver l'indentation (code source) :
let opts = SanitizeOptions::default()
    .with_collapse_whitespace(false)
    .with_max_blank_lines(2);
let out = CleanText::with_options("fn main() {\n    run();\n}", &opts);
```

## Exemple complet

```bash
cargo run --example cleaning_flow
```

## Limites

- `token_estimate()` est une **heuristique** (≈ 4 caractères ASCII par token) : elle ne remplace pas le tokenizer du modèle cible.
- Le retrait HTML est un nettoyeur de texte, **pas un parseur HTML conforme** ni une défense contre le XSS : ne l'utilisez pas pour produire du HTML sûr.
- Les caractères `ZWJ`/`ZWNJ` (`U+200C/D`) sont supprimés par sécurité, ce qui peut dégrader certains emojis composés ou scripts (ex. persan).
- Aucune normalisation Unicode (NFC/NFKC), faute de dépendance ; à appliquer en amont si nécessaire.

## Historique des versions

- **0.2.0** : `InputError` enrichi (taille, position UTF-8) avec `Display`/`Error` ; suppression des caractères bidi, zéro-width, BOM et *Unicode Tags* ; mode HTML (balises, scripts, styles, commentaires, entités) ; normalisation des fins de ligne, des espaces et des lignes vides ; `SanitizeOptions` ; estimation de tokens améliorée ; `clean_bytes`, `Ingest`, `Sanitizer` ; `PipelineStep` désormais implémenté. *Changement incompatible* : `InputError::PayloadTooLarge` / `InvalidUtf8` portent désormais des champs, et `CleanText::new` compacte les espaces et rogne les bords.
- **0.1.0** : version initiale (modules `input` et `sanitizer`).

## Licence

GPL-2.0-or-later — Copyright (C) 2026 Jorge Andre Castro