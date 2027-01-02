use super::*;

/// Page tokens are offsets this engine issued: empty is the first page,
/// anything negative, past BIGINT or not a number is refused; a full page
/// has a next token unless it would leave BIGINT.
#[test]
fn test_paging() {
    assert_eq!(page_offset("").unwrap(), 0);
    assert_eq!(page_offset("50").unwrap(), 50);
    for bad in ["-1", "x", "9223372036854775808"] {
        let refused = page_offset(bad).expect_err("accepted");
        assert_eq!(refused.field, "page_token", "{bad:?}");
    }
    assert_eq!(page_limit(0), DEFAULT_PAGE_SIZE);
    assert_eq!(page_limit(10_000), MAX_PAGE_SIZE);
    assert_eq!(next_page(0, 50, 50), "50");
    assert_eq!(next_page(0, 50, 49), "");
    assert_eq!(next_page(i64::MAX as u64, 50, 50), "");
}
