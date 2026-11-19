use cleaner_llm_text::input::{Ingest, DEFAULT_MAX_SIZE};
use cleaner_llm_text::sanitizer::{SanitizeOptions, Sanitizer};
use cleaner_llm_text::{clean_bytes, PipelineStep};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    
    let raw = "<h1>Title</h1><p>Text&nbsp;with \u{0000}control and \u{200B}invisible characters.</p>";
    let cleaned = clean_bytes(raw.as_bytes(), 1024, &SanitizeOptions::for_html())?;
    println!("Cleaned text: {cleaned}");
    println!("Estimated tokens: {}", cleaned.token_estimate());
    println!("Bytes saved: {}", cleaned.bytes_saved());
    println!("Invisible characters removed: {}", cleaned.removed_invisible());

    let text = Ingest::new(DEFAULT_MAX_SIZE).execute(b"Hello\r\n\r\n\r\nworld".to_vec())?;
    let out = Sanitizer::default().execute(text)?;
    println!("{:?}", out.content());
    Ok(())
}