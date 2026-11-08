use cleaner_llm_text::input::{Ingest, DEFAULT_MAX_SIZE};
use cleaner_llm_text::sanitizer::{SanitizeOptions, Sanitizer};
use cleaner_llm_text::{clean_bytes, PipelineStep};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Pipeline en une ligne.
    let raw = "<h1>Titre</h1><p>Texte&nbsp;avec \u{0000}contrôles et \u{200B}invisibles.</p>";
    let cleaned = clean_bytes(raw.as_bytes(), 1024, &SanitizeOptions::for_html())?;
    println!("Texte nettoyé : {cleaned}");
    println!("Tokens estimés : {}", cleaned.token_estimate());
    println!("Octets économisés : {}", cleaned.bytes_saved());
    println!("Caractères invisibles supprimés : {}", cleaned.removed_invisible());

    // 2. Étapes explicites via PipelineStep.
    let text = Ingest::new(DEFAULT_MAX_SIZE).execute(b"Bonjour\r\n\r\n\r\nmonde".to_vec())?;
    let out = Sanitizer::default().execute(text)?;
    println!("{:?}", out.content());
    Ok(())
}