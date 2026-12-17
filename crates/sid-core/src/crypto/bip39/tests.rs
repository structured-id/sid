use super::*;

#[test]
fn encode_decode_roundtrip() {
    let entropy: [u8; 32] = [
        0x0C, 0x1E, 0x24, 0xE5, 0x91, 0x77, 0x79, 0xD2, 0x97, 0xE1, 0x4D, 0x45, 0xF1, 0x4E, 0x1A,
        0x1A, 0x6E, 0xAA, 0x52, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ];
    let words = encode(&entropy).unwrap();
    assert_eq!(words.len(), 24);
    let recovered = decode(&words).unwrap();
    assert_eq!(recovered, entropy);
}

#[test]
fn encode_produces_24_words() {
    let entropy = [0xABu8; 32];
    let words = encode(&entropy).unwrap();
    assert_eq!(words.len(), 24);
    for word in &words {
        assert!(
            wordlist::WORDLIST.contains(&word.as_str()),
            "word '{}' not in wordlist",
            word
        );
    }
}

#[test]
fn all_zeros_entropy() {
    let entropy = [0u8; 32];
    let words = encode(&entropy).unwrap();
    assert_eq!(words.len(), 24);
    // First word for all-zero bits should be "abandon" (index 0)
    assert_eq!(words[0], "abandon");
    let recovered = decode(&words).unwrap();
    assert_eq!(recovered, entropy);
}

#[test]
fn all_ones_entropy() {
    let entropy = [0xFFu8; 32];
    let words = encode(&entropy).unwrap();
    assert_eq!(words.len(), 24);
    // All 1-bits → index 2047 = "zoo"
    assert_eq!(words[0], "zoo");
    let recovered = decode(&words).unwrap();
    assert_eq!(recovered, entropy);
}

#[test]
fn checksum_detects_corruption() {
    let entropy = [0x42u8; 32];
    let mut words = encode(&entropy).unwrap();
    // Corrupt one word
    words[5] = "abandon".to_string();
    assert!(!validate_checksum(&words));
    assert!(matches!(decode(&words), Err(Bip39Error::ChecksumMismatch)));
}

#[test]
fn wrong_word_count() {
    let words: Vec<String> = vec!["abandon".to_string(); 12];
    assert!(matches!(decode(&words), Err(Bip39Error::InvalidWordCount)));
}

#[test]
fn unknown_word() {
    let mut words: Vec<String> = vec!["abandon".to_string(); 24];
    words[3] = "notaword".to_string();
    assert!(matches!(decode(&words), Err(Bip39Error::UnknownWord(_))));
}

#[test]
fn generate_produces_valid_mnemonic() {
    let (words, entropy) = generate().unwrap();
    assert_eq!(words.len(), 24);
    assert!(validate_checksum(&words));
    let recovered = decode(&words).unwrap();
    assert_eq!(recovered, entropy);
}

#[test]
fn two_generates_differ() {
    let (w1, _) = generate().unwrap();
    let (w2, _) = generate().unwrap();
    assert_ne!(w1, w2);
}

#[test]
fn case_insensitive_decode() {
    let entropy = [0x42u8; 32];
    let words = encode(&entropy).unwrap();
    let upper: Vec<String> = words.iter().map(|w| w.to_uppercase()).collect();
    let recovered = decode(&upper).unwrap();
    assert_eq!(recovered, entropy);
}

#[test]
fn wordlist_has_2048_entries() {
    assert_eq!(wordlist::WORDLIST.len(), 2048);
}

#[test]
fn wordlist_sorted_and_unique() {
    let wl = wordlist::WORDLIST;
    for i in 1..wl.len() {
        assert!(
            wl[i] > wl[i - 1],
            "wordlist not sorted at index {}: '{}' <= '{}'",
            i,
            wl[i],
            wl[i - 1]
        );
    }
}
