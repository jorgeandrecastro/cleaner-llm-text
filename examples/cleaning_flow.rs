// Copyright (C) 2026 Jorge Andre Castro
// License: GPL-2.0-or-later
//
// Exemple : nettoie un texte brut, valide sa taille et son encodage UTF-8,
// et affiche le résultat ainsi que l'estimation des tokens.
//
// Lancer avec : cargo run --example cleaning_flow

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