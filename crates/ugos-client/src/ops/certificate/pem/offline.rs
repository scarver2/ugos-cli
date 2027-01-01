use super::{INVALID_INPUT, encode_certificate, parse_pem, require_current};
use crate::client::loopback::Test;
use crate::error::UgosError::Refused;

#[test]
fn pem_accepts_crlf_whitespace_and_multiple_blocks_in_order() -> Test {
    let text=b" \r\n-----BEGIN CERTIFICATE-----\r\nY W\tJj\r\n-----END CERTIFICATE-----\r\n\n-----BEGIN CERTIFICATE-----\nZA==\n-----END CERTIFICATE-----";
    let blocks = parse_pem(text, &["CERTIFICATE"])?;
    assert_eq!(blocks.len(), 2);
    assert_eq!(blocks[0].label, "CERTIFICATE");
    assert_eq!(blocks[0].der, b"abc");
    assert_eq!(blocks[1].der, b"d");
    assert!(matches!(require_current(text), Err(Refused(m)) if m == INVALID_INPUT));
    Ok(())
}

#[test]
fn encoding_wraps_at_64_columns_and_round_trips_opaque_bytes() -> Test {
    let bytes = [0xab; 49];
    let encoded = encode_certificate(&bytes);
    let text = std::str::from_utf8(&encoded)?;
    assert_eq!(
        text.lines().map(str::len).collect::<Vec<_>>(),
        [27, 64, 4, 25]
    );
    assert!(text.ends_with("-----END CERTIFICATE-----\n"));
    assert_eq!(parse_pem(&encoded, &["CERTIFICATE"])?[0].der, bytes);
    Ok(())
}

#[test]
fn malformed_framing_and_encoding_only_return_generic_errors() {
    for input in [
        b"\xff".as_slice(),b" \n",
        b"-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----",
        b"-----BEGIN CERTIFICATE-----\nYQ==",
        b"-----BEGIN CERTIFICATE-----\nYQ==\n-----END KEY-----",
        b"-----BEGIN CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----",
        b"-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\ntrailing",
        b"-----BEGIN CERTIFICATE-----\n\xc3\xa9\n-----END CERTIFICATE-----",
        b"-----BEGIN CERTIFICATE-----\n%%%\n-----END CERTIFICATE-----",
    ] {
        assert!(matches!(parse_pem(input,&["CERTIFICATE"]), Err(Refused(m)) if m == INVALID_INPUT));
    }
}
