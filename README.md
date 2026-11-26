# cleaner-llm-text

[![Crates.io](https://img.shields.io/crates/v/cleaner-llm-text.svg)](https://crates.io/crates/cleaner-llm-text)
[![Downloads](https://img.shields.io/crates/d/cleaner-llm-text.svg)](https://crates.io/crates/cleaner-llm-text)
[![docs.rs](https://docs.rs/cleaner-llm-text/badge.svg)](https://docs.rs/cleaner-llm-text)
[![License](https://img.shields.io/crates/l/cleaner-llm-text.svg)](LICENSE)

A lightweight library with **no dependencies** and **no `unsafe` code** for validating, cleaning, and normalizing plain text or HTML before adding it to an LLM's context: fewer tokens, less noise, and fewer risks.

## Features

| Module | Purpose | Security / robustness |
|---|---|---|
| `input` | Ingestion, size limits, strict UTF-8 decoding | DoS protection; typed errors (`Display` + `std::error::Error`) include the size and position of the invalid byte |
| `sanitizer` | Cleaning, HTML removal, normalization, token estimation | Removes control characters, bidi characters, zero-width characters, BOM, and *Unicode Tags* (hidden injection) |
| `PipelineStep` | Trait for composing steps | `Ingest` and `Sanitizer` are provided |

### What gets cleaned

- Control characters (except `\n` and `\t`); line endings `\r\n`, `\r`, and `U+2028` are normalized to `\n`.
- Invisible or directional characters: `U+200B–200F`, `U+202A–202E`, `U+2060–2064`, `U+2066–2069`, `U+FEFF`, `U+00AD`, `U+E0000–E007F`, and others.
- HTML mode: tags, comments, `<script>` and `<style>` content, and common entities (`&amp;`, `&#65;`, `&#x41;`, etc.). Block elements (`<p>`, `<div>`, `<br>`, `<li>`, etc.) become line breaks.
- Whitespace is collapsed, consecutive blank lines are limited, and text edges are trimmed (all configurable).

## Installation

```toml
[dependencies]
cleaner-llm-text = "0.3"
```

MSRV: Rust 1.95. No external dependencies: only `std`.

## Usage

### One-line pipeline

```rust
use cleaner_llm_text::{clean_bytes, sanitizer::SanitizeOptions};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let raw = "<p>Hello&nbsp;World! Text with \u{0000}control characters.</p>";

    // 1,024-byte limit, HTML input.
    let cleaned = clean_bytes(raw.as_bytes(), 1024, &SanitizeOptions::for_html())?;

    println!("Cleaned text: {cleaned}");
    println!("Estimated tokens: {}", cleaned.token_estimate());
    println!("Suspicious characters removed: {}", cleaned.removed_invisible());
    Ok(())
}
```

### Explicit steps

```rust
use cleaner_llm_text::input::{Ingest, DEFAULT_MAX_SIZE};
use cleaner_llm_text::sanitizer::Sanitizer;
use cleaner_llm_text::PipelineStep;

let text = Ingest::new(DEFAULT_MAX_SIZE).execute(b"Hello\r\n\r\n\r\nworld".to_vec())?;
let clean = Sanitizer::default().execute(text)?;
assert_eq!(clean.content(), "Hello\n\nworld");
# Ok::<(), cleaner_llm_text::input::InputError>(())
```

### Options

```rust
use cleaner_llm_text::sanitizer::{CleanText, SanitizeOptions};

// Preserve indentation (for source code):
let opts = SanitizeOptions::default()
    .with_collapse_whitespace(false)
    .with_max_blank_lines(2);
let out = CleanText::with_options("fn main() {\n    run();\n}", &opts);
```

## Complete example

```bash
cargo run --example cleaning_flow
```

## Limitations

- `token_estimate()` is a **heuristic** (about 4 ASCII characters per token); it does not replace the target model's tokenizer.
- HTML removal is a text cleaner, **not a compliant HTML parser** or an XSS defense: do not use it to produce safe HTML.
- `ZWJ`/`ZWNJ` (`U+200C/D`) are removed for safety, which can degrade some compound emoji or scripts (e.g. Persian).
- No Unicode normalization (NFC/NFKC) is performed, because the crate has no dependencies; apply it upstream if needed.

## Changelog

- **0.2.1**: English version , Doc , README and Cargo.toml

- **0.2.0**: Enriched `InputError` (size, UTF-8 position) with `Display`/`Error`; removal of bidi, zero-width, BOM, and *Unicode Tag* characters; HTML mode (tags, scripts, styles, comments, entities); normalization of line endings, whitespace, and blank lines; `SanitizeOptions`; improved token estimation; `clean_bytes`, `Ingest`, and `Sanitizer`; `PipelineStep` is now implemented. *Breaking change*: `InputError::PayloadTooLarge` / `InvalidUtf8` now include fields, and `CleanText::new` collapses whitespace and trims edges.
- **0.1.0**: Initial release (`input` and `sanitizer` modules).

## 🛡️ License

Licensed under either of:

    MIT license (http://opensource.org/licenses/MIT)

    Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)

at your option.

## 🦅 About

Developed by Jorge Andre Castro.

