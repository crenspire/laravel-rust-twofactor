use crenspire_twofactor::{
    InvalidSecret, QrCodeTooLong, code_at, decode_secret, generate_recovery_codes, generate_secret, hotp, otpauth_uri,
    qr_code_svg, timestep,
};

const KEY: &[u8] = b"12345678901234567890";

/// The test vectors of RFC 6238, appendix B, for HMAC-SHA1 with 8-digit codes.
#[test]
fn the_rfc_6238_test_vectors() {
    let vectors = [
        (59, 0x1, "94287082"),
        (1_111_111_109, 0x23_523_EC, "07081804"),
        (1_111_111_111, 0x23_523_ED, "14050471"),
        (1_234_567_890, 0x273_EF07, "89005924"),
        (2_000_000_000, 0x3F9_40AA, "69279037"),
        (20_000_000_000, 0x27BC_86AA, "65353130"),
    ];

    for (unix, step, code) in vectors {
        assert_eq!(timestep(unix), step, "the time step at {unix}");
        assert_eq!(hotp(KEY, timestep(unix) as u64, 8), code, "the code at {unix}");
    }
}

/// The test vectors of RFC 4226, appendix D, truncated to 6 digits as authenticator apps do.
#[test]
fn the_rfc_4226_test_vectors() {
    let codes = [
        "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489",
    ];

    for (counter, code) in codes.into_iter().enumerate() {
        assert_eq!(hotp(KEY, counter as u64, 6), code, "HOTP({counter})");
    }
}

#[test]
fn code_at_decodes_the_base32_secret() {
    // base32 of "12345678901234567890".
    let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    for written in [secret.to_owned(), secret.to_lowercase(), format!("{secret}====")] {
        assert_eq!(code_at(&written, 59), Ok("287082".to_owned()));
    }
    assert_eq!(code_at("not base32!", 59), Err(InvalidSecret));
    assert!(decode_secret("").is_err());
}

#[test]
fn generated_secrets_are_160_bit_base32() {
    // Generating needs no application, only the operating system's randomness.
    let a = generate_secret().expect("randomness");
    let b = generate_secret().expect("randomness");

    assert_eq!(a.len(), 32);
    assert_ne!(a, b);
    assert_eq!(decode_secret(&a).map(|key| key.len()), Ok(20));
}

#[test]
fn recovery_codes_are_eight_random_codes() {
    let codes = generate_recovery_codes().expect("randomness");

    assert_eq!(codes.len(), 8);
    for code in &codes {
        assert_eq!(code.len(), 21);
        assert_eq!(&code[10..11], "-");
        assert_eq!(code, &code.to_lowercase());
    }
    let mut unique = codes.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), 8);
}

#[test]
fn the_otpauth_uri_encodes_its_label_as_authenticator_apps_expect() {
    assert_eq!(
        otpauth_uri("Acme Inc", "taylor@example.com", "JBSWY3DPEHPK3PXP"),
        "otpauth://totp/Acme%20Inc:taylor%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Acme%20Inc&algorithm=SHA1&digits=6&period=30",
    );
}

#[test]
fn qr_codes_are_svg_images_with_a_quiet_zone() {
    let svg = qr_code_svg("hello", 192).expect("hello fits");

    // "hello" fits a version 1 symbol, 21 modules wide, plus 4 on each side.
    assert!(svg.starts_with(r#"<svg xmlns="http://www.w3.org/2000/svg" width="192""#));
    assert!(svg.contains(r#"viewBox="0 0 29 29""#));
    assert!(svg.contains(r##"<path fill="#000000" d="M4 4h1v1h-1z"##));

    // A 126-byte URI needs version 8 at level M: 49 modules, plus 4 on each side.
    let uri = otpauth_uri("Acme", "taylor@example.com", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP");
    assert_eq!(uri.len(), 126);
    assert!(
        qr_code_svg(&uri, 192)
            .expect("the URI fits")
            .contains(r#"viewBox="0 0 57 57""#)
    );

    assert_eq!(qr_code_svg(&"x".repeat(3000), 192), Err(QrCodeTooLong));
}
