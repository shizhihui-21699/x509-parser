//! Tests for the structured validation diagnostics.

#![cfg(feature = "validate")]

use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;
use x509_parser::validate::*;

fn validate(der: &[u8]) -> (bool, VecLogger) {
    let (_, cert) = X509Certificate::from_der(der).expect("could not parse certificate");
    let mut logger = VecLogger::default();
    let res = X509StructureValidator
        .chain(X509CertificateValidator)
        .validate(&cert, &mut logger);
    (res, logger)
}

fn has_code(logger: &VecLogger, code: DiagnosticCode) -> bool {
    logger.diagnostics().iter().any(|d| d.code == code)
}

#[test]
fn diagnostic_codes_are_stable_strings() {
    // Spot-check a few codes: these strings are part of the public API.
    assert_eq!(DiagnosticCode::KeyUsageEmpty.as_str(), "x509-key-usage-001");
    assert_eq!(
        DiagnosticCode::UnsupportedCriticalExtension.as_str(),
        "x509-extensions-004"
    );
    assert_eq!(
        DiagnosticCode::SubjectEmptyWithoutSan.as_str(),
        "x509-subject-001"
    );
    assert_eq!(
        DiagnosticCode::BasicConstraintsNotCaWithKeyCertSign.as_str(),
        "x509-combination-001"
    );
    assert_eq!(DiagnosticCode::KeyUsageEmpty.category(), "key-usage");
    // every code has a distinct string
    let mut seen = std::collections::HashSet::new();
    for code in DiagnosticCode::ALL {
        assert!(seen.insert(code.as_str()), "duplicate code {}", code);
    }
}

#[test]
fn key_usage_all_zero_fails_validation() {
    // Regression: an all-zero keyUsage used to be logged as an error, but the
    // validator still returned true.
    let ext = vec![x509_extension_key_usage(0)];
    let item: &[x509_parser::extensions::X509Extension<'_>] = ext.as_slice();
    let mut logger = VecLogger::default();
    let res = X509ExtensionsValidator.validate(&item, &mut logger);
    assert!(!res, "all-zero KeyUsage must fail validation");
    assert!(has_code(&logger, DiagnosticCode::KeyUsageEmpty));
}

#[test]
fn not_ca_with_key_cert_sign_fails_validation() {
    use x509_parser::extensions::{BasicConstraints, KeyUsage, ParsedExtension, X509Extension};
    let extensions = vec![
        X509Extension::new(
            asn1_rs::oid!(2.5.29 .19),
            true,
            asn1_rs::Input::from(&[]),
            ParsedExtension::BasicConstraints(BasicConstraints {
                ca: false,
                path_len_constraint: None,
            }),
        ),
        X509Extension::new(
            asn1_rs::oid!(2.5.29 .15),
            true,
            asn1_rs::Input::from(&[]),
            ParsedExtension::KeyUsage(KeyUsage {
                flags: (1 << 5) | (1 << 6),
            }),
        ),
    ];
    let item: &[X509Extension<'_>] = extensions.as_slice();
    let mut logger = VecLogger::default();
    let res = X509ExtensionsValidator.validate(&item, &mut logger);
    assert!(!res);
    let diagnostic = logger
        .diagnostics()
        .iter()
        .find(|d| d.code == DiagnosticCode::BasicConstraintsNotCaWithKeyCertSign)
        .expect("expected a cross-extension conflict diagnostic");
    // the diagnostic points at both extensions involved
    match &diagnostic.location {
        DiagnosticLocation::ExtensionConflict { extensions } => {
            assert_eq!(extensions.len(), 2);
            assert!(extensions.iter().any(|e| e.index == 0));
            assert!(extensions.iter().any(|e| e.index == 1));
        }
        other => panic!("unexpected location: {:?}", other),
    }
}

fn x509_extension_key_usage(flags: u16) -> x509_parser::extensions::X509Extension<'static> {
    x509_parser::extensions::X509Extension::new(
        asn1_rs::oid!(2.5.29 .15),
        true,
        asn1_rs::Input::from(&[]),
        x509_parser::extensions::ParsedExtension::KeyUsage(x509_parser::extensions::KeyUsage {
            flags,
        }),
    )
}

#[test]
fn empty_subject_without_san_fails() {
    let der = include_bytes!("../assets/validate/leaf_nosan.der");
    let (res, logger) = validate(der);
    assert!(!res, "diagnostics: {:?}", logger.diagnostics());
    assert!(has_code(&logger, DiagnosticCode::SubjectEmptyWithoutSan));
}

#[test]
fn empty_subject_with_non_critical_san_fails() {
    let der = include_bytes!("../assets/validate/leaf_san_nocrit.der");
    let (res, logger) = validate(der);
    assert!(!res, "diagnostics: {:?}", logger.diagnostics());
    assert!(has_code(
        &logger,
        DiagnosticCode::SubjectEmptySanNotCritical
    ));
}

#[test]
fn empty_subject_with_critical_san_passes() {
    let der = include_bytes!("../assets/validate/leaf_san_crit.der");
    let (res, logger) = validate(der);
    assert!(
        res,
        "an empty subject with a critical SAN is valid, diagnostics: {:?}",
        logger.diagnostics()
    );
    assert!(logger.errors().is_empty());
}

#[test]
fn san_entry_location_has_index() {
    // The `extension1.der` sample has a SAN extension at index 5.
    let der = include_bytes!("../assets/extension1.der");
    let (_, cert) = X509Certificate::from_der(der).expect("could not parse certificate");
    // run the extension validator on a SAN whose 2nd entry has an invalid charset
    let ext = x509_parser::extensions::X509Extension::new(
        asn1_rs::oid!(2.5.29 .17),
        false,
        asn1_rs::Input::from(&[]),
        x509_parser::extensions::ParsedExtension::SubjectAlternativeName(
            x509_parser::extensions::SubjectAlternativeName(vec![
                x509_parser::extensions::GeneralName::DNSName("ok.example.com"),
                x509_parser::extensions::GeneralName::DNSName("bad\u{00e9}.example.com"),
            ]),
        ),
    );
    let extensions = vec![ext];
    let item: &[x509_parser::extensions::X509Extension<'_>] = extensions.as_slice();
    let mut logger = VecLogger::default();
    let _ = X509ExtensionsValidator.validate(&item, &mut logger);
    let diagnostic = logger
        .diagnostics()
        .iter()
        .find(|d| d.code == DiagnosticCode::SubjectAltNameInvalidCharset)
        .expect("expected a SAN charset diagnostic");
    match &diagnostic.location {
        DiagnosticLocation::ExtensionEntry { index, .. } => assert_eq!(*index, 1),
        other => panic!("unexpected location: {:?}", other),
    }
    // extension indices are part of the sample: SAN is extension #5
    assert!(cert.extensions().len() > 5);
}

#[test]
fn legacy_string_logger_still_receives_messages() {
    // The historical API: a closure-based logger only sees strings, and must
    // receive the very same messages as before.
    let der = include_bytes!("../assets/unsupported_critical_ext.der");
    let (_, cert) = X509Certificate::from_der(der).expect("could not parse certificate");
    let mut warnings = Vec::new();
    let mut errors = Vec::new();
    let res = X509StructureValidator.validate(
        &cert,
        &mut CallbackLogger::new(
            |s: &str| warnings.push(s.to_owned()),
            |s: &str| errors.push(s.to_owned()),
        ),
    );
    assert!(!res);
    assert_eq!(
        errors,
        vec!["Unsupported critical extension 1.2.3.4.5.6.7.8.9".to_string()]
    );
    assert!(warnings.is_empty());
}

#[test]
#[allow(deprecated)]
fn deprecated_validate_trait_still_works() {
    let der = include_bytes!("../assets/unsupported_critical_ext.der");
    let (_, cert) = X509Certificate::from_der(der).expect("could not parse certificate");
    let (ok, warnings, errors) = cert.validate_to_vec();
    assert!(!ok);
    assert!(warnings.is_empty());
    assert_eq!(
        errors,
        vec!["Unsupported critical extension 1.2.3.4.5.6.7.8.9".to_string()]
    );
}

#[test]
fn sample_certificates_keep_their_verdicts() {
    // Regression test: the verdict of the bundled sample certificates must not
    // change. Only `unsupported_critical_ext.der` is rejected.
    let samples: &[(&str, &[u8], bool)] = &[
        (
            "ca_minimalcrl.der",
            include_bytes!("../assets/ca_minimalcrl.der"),
            true,
        ),
        (
            "certificate.der",
            include_bytes!("../assets/certificate.der"),
            true,
        ),
        (
            "duplicate_value_in_authority_info_access.der",
            include_bytes!("../assets/duplicate_value_in_authority_info_access.der"),
            true,
        ),
        ("ed25519.der", include_bytes!("../assets/ed25519.der"), true),
        (
            "extension1.der",
            include_bytes!("../assets/extension1.der"),
            true,
        ),
        (
            "extension2.der",
            include_bytes!("../assets/extension2.der"),
            true,
        ),
        ("IGC_A.der", include_bytes!("../assets/IGC_A.der"), true),
        (
            "lets-encrypt-x3-cross-signed.der",
            include_bytes!("../assets/lets-encrypt-x3-cross-signed.der"),
            true,
        ),
        (
            "no_extensions.der",
            include_bytes!("../assets/no_extensions.der"),
            true,
        ),
        (
            "p521-selfsigned.der",
            include_bytes!("../assets/p521-selfsigned.der"),
            true,
        ),
        (
            "unique_ids.der",
            include_bytes!("../assets/unique_ids.der"),
            true,
        ),
        (
            "unsupported_critical_ext.der",
            include_bytes!("../assets/unsupported_critical_ext.der"),
            false,
        ),
        (
            "unsupported_noncritical_ext.der",
            include_bytes!("../assets/unsupported_noncritical_ext.der"),
            true,
        ),
        ("v1.der", include_bytes!("../assets/v1.der"), true),
    ];
    for (name, der, expected) in samples {
        let (res, logger) = validate(der);
        assert_eq!(
            res,
            *expected,
            "verdict changed for {name}, diagnostics: {:?}",
            logger.diagnostics()
        );
    }
}
