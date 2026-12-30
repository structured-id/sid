use super::*;

/// Keys of different kinds stay apart even where one's text is the other's.
/// Bug prevented: a state stored under an identifier answered to a caller
/// naming the same characters as text.
#[test]
fn kinds_never_equal() {
    let id = Uuid::now_v7();
    let text = id.to_string();
    let keys = [
        CeremonyKey::from(id),
        CeremonyKey::from(id.as_bytes().as_slice()),
        CeremonyKey::from(text.as_str()),
        CeremonyKey::from(text.as_bytes()),
    ];
    for (i, a) in keys.iter().enumerate() {
        for (j, b) in keys.iter().enumerate() {
            assert_eq!(a == b, i == j, "{a:?} {b:?}");
        }
    }
}

/// The text of a key is what a sealed value is bound to: a UUID as it is
/// written, bytes in hex, text as it is.
#[test]
fn the_text_of_a_key() {
    let id = Uuid::now_v7();
    assert_eq!(CeremonyKey::from(id).to_string(), id.to_string());
    assert_eq!(CeremonyKey::from(vec![0x00, 0xff]).to_string(), "00ff");
    assert_eq!(CeremonyKey::from("state:1").to_string(), "state:1");
}

/// A key survives a transfer's serialization with its kind, bytes outside
/// UTF-8 included.
#[test]
fn a_key_moves_with_its_kind() {
    for key in [
        CeremonyKey::from(Uuid::now_v7()),
        CeremonyKey::from(vec![0xff, 0x00, 0xc3]),
        CeremonyKey::from("text"),
    ] {
        let moved: CeremonyKey<'static> =
            serde_json::from_slice(&serde_json::to_vec(&key).unwrap()).unwrap();
        assert_eq!(moved, key);
        assert_eq!(key.clone().into_owned(), key);
    }
}
