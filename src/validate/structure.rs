use super::{Logger, Validator};
use crate::certificate::*;
use crate::extensions::{ParsedExtension, X509Extension};
use crate::public_key::PublicKey;
use crate::validate::{
    report, Diagnostic, DiagnosticCode, DiagnosticLocation, ExtensionRef, NameKind,
};
use crate::x509::{SubjectPublicKeyInfo, X509Version};

/// Default X.509 structure validator for `X509Certificate`
///
/// This [`Validator`] iterates the X.509 Certificate fields, and verifies the
/// DER encoding and structure:
/// - numbers with wrong encoding/sign (for ex. serial number)
/// - strings with characters not allowed in DER type (for ex. '*' in `PrintableString`)
/// - the signature algorithm is the same in the TBS certificate and the certificate
///
/// Each problem is reported as a [`Diagnostic`](crate::validate::Diagnostic),
/// carrying a stable code, a severity and the location of the faulty element.
/// Loggers that only implement `warn`/`err` still receive the diagnostic message.
///
/// # Examples
///
/// Validate structure, collect warnings and errors to a `Vec`:
///
/// ```
/// use x509_parser::certificate::X509Certificate;
/// use x509_parser::validate::*;
///
/// # #[allow(deprecated)]
/// #[cfg(feature = "validate")]
/// fn validate_certificate(x509: &X509Certificate<'_>) -> Result<(), &'static str> {
///     let mut logger = VecLogger::default();
///     println!("  Subject: {}", x509.subject());
///     // validate and print warnings and errors to stderr
///     let ok = X509StructureValidator.validate(&x509, &mut logger);
///     print!("Structure validation status: ");
///     if ok {
///         println!("Ok");
///     } else {
///         println!("FAIL");
///     }
///     for diagnostic in logger.diagnostics() {
///         eprintln!("  [{}] {}", diagnostic.severity.letter(), diagnostic);
///     }
///     println!();
///     if !logger.errors().is_empty() {
///         return Err("validation failed");
///     }
///     Ok(())
/// }
/// ```
#[derive(Debug, Default)]
pub struct X509StructureValidator;

impl<'a> Validator<'a> for X509StructureValidator {
    type Item = X509Certificate<'a>;

    fn validate<L: Logger>(&self, item: &'a Self::Item, l: &'_ mut L) -> bool {
        let mut res = true;
        res &= TbsCertificateStructureValidator.validate(&item.tbs_certificate, l);
        // RFC 5280 4.1.1.2: the signature algorithm in the TBS certificate MUST
        // match the one used to sign the certificate. Only the algorithms are
        // compared: the encoded parameters may differ (for ex. NULL vs absent).
        if item.tbs_certificate.signature.algorithm != item.signature_algorithm.algorithm {
            let diagnostic = Diagnostic::new(
                DiagnosticCode::SignatureAlgorithmMismatch,
                DiagnosticLocation::Field("tbsCertificate.signature"),
                format!(
                    "TBS signature algorithm ({}) does not match certificate signature algorithm ({})",
                    item.tbs_certificate.signature.algorithm, item.signature_algorithm.algorithm
                ),
            );
            res &= !report(l, diagnostic);
        }
        res
    }
}

/// Return the extension at `index`, with its reference and criticality.
fn extension_ref(extensions: &[X509Extension<'_>], index: usize) -> (ExtensionRef, bool) {
    let ext = &extensions[index];
    (ExtensionRef::new(index, &ext.oid), ext.critical)
}

/// Default X.509 structure validator for `TbsCertificate`
#[derive(Debug, Default)]
pub struct TbsCertificateStructureValidator;

impl<'a> Validator<'a> for TbsCertificateStructureValidator {
    type Item = TbsCertificate<'a>;

    fn validate<L: Logger>(&self, item: &'a Self::Item, l: &'_ mut L) -> bool {
        let mut res = true;
        // version must be 0, 1 or 2
        if item.version.0 >= 3 {
            let diagnostic = Diagnostic::new(
                DiagnosticCode::InvalidVersion,
                DiagnosticLocation::Field("tbsCertificate.version"),
                "Invalid version",
            );
            res &= !report(l, diagnostic);
        }
        let b = item.raw_serial();
        if b.is_empty() {
            let diagnostic = Diagnostic::new(
                DiagnosticCode::SerialEmpty,
                DiagnosticLocation::Field("tbsCertificate.serialNumber"),
                "Serial is empty",
            );
            res &= !report(l, diagnostic);
        } else {
            // check MSB of serial
            if b[0] & 0x80 != 0 {
                let diagnostic = Diagnostic::new(
                    DiagnosticCode::SerialNegative,
                    DiagnosticLocation::Field("tbsCertificate.serialNumber"),
                    "Serial number is negative",
                );
                res &= !report(l, diagnostic);
            }
            // check leading zeroes in serial
            if b.len() > 1 && b[0] == 0 && b[1] & 0x80 == 0 {
                let diagnostic = Diagnostic::new(
                    DiagnosticCode::SerialLeadingZeroes,
                    DiagnosticLocation::Field("tbsCertificate.serialNumber"),
                    "Leading zeroes in serial number",
                );
                res &= !report(l, diagnostic);
            }
        }
        // issuer must be a non-empty name (RFC 5280 4.1.2.4)
        if item.issuer.iter_attributes().next().is_none() {
            let diagnostic = Diagnostic::new(
                DiagnosticCode::IssuerEmpty,
                DiagnosticLocation::Field("tbsCertificate.issuer"),
                "Issuer name is empty",
            );
            res &= !report(l, diagnostic);
        }
        // subject/issuer: verify charsets
        res &= validate_subject_and_issuer_name(item, l);
        // subject public key
        res &= X509PublicKeyValidator.validate(&item.subject_pki, l);
        // validity: dates <= 2049 must use UTCTime, >= 2050 must use GeneralizedTime
        let validity = item.validity();
        let year_notbefore = validity.not_before.to_datetime().year();
        if year_notbefore <= 2049 {
            if !validity.not_before.is_utctime() {
                let diagnostic = Diagnostic::new(
                    DiagnosticCode::TimeEncoding,
                    DiagnosticLocation::Field("tbsCertificate.validity.notBefore"),
                    "year <= 2049 should use UTCTime (notBefore)",
                );
                res &= !report(l, diagnostic);
            }
        } else if !validity.not_before.is_generalizedtime() {
            let diagnostic = Diagnostic::new(
                DiagnosticCode::TimeEncoding,
                DiagnosticLocation::Field("tbsCertificate.validity.notBefore"),
                "year >= 2050 should use GeneralizedTime (notBefore)",
            );
            res &= !report(l, diagnostic);
        }
        let year_notafter = validity.not_after.to_datetime().year();
        if year_notafter <= 2049 {
            if !validity.not_after.is_utctime() {
                let diagnostic = Diagnostic::new(
                    DiagnosticCode::TimeEncoding,
                    DiagnosticLocation::Field("tbsCertificate.validity.notAfter"),
                    "year <= 2049 should use UTCTime (notAfter)",
                );
                res &= !report(l, diagnostic);
            }
        } else if !validity.not_after.is_generalizedtime() {
            let diagnostic = Diagnostic::new(
                DiagnosticCode::TimeEncoding,
                DiagnosticLocation::Field("tbsCertificate.validity.notAfter"),
                "year >= 2050 should use GeneralizedTime (notAfter)",
            );
            res &= !report(l, diagnostic);
        }
        // notBefore must not be later than notAfter
        if validity.not_before > validity.not_after {
            let diagnostic = Diagnostic::new(
                DiagnosticCode::ValidityOrderInvalid,
                DiagnosticLocation::Field("tbsCertificate.validity"),
                format!(
                    "notBefore ({}) is later than notAfter ({})",
                    validity.not_before, validity.not_after
                ),
            );
            res &= !report(l, diagnostic);
        }
        if item.version == X509Version::V1 {
            // unique identifiers: version must 2 or 3
            if item.issuer_uid.is_some() {
                let diagnostic = Diagnostic::new(
                    DiagnosticCode::UniqueIdentifierInV1,
                    DiagnosticLocation::Field("tbsCertificate.issuerUniqueID"),
                    "issuerUniqueID present but version 1",
                );
                res &= !report(l, diagnostic);
            }
            if item.subject_uid.is_some() {
                let diagnostic = Diagnostic::new(
                    DiagnosticCode::UniqueIdentifierInV1,
                    DiagnosticLocation::Field("tbsCertificate.subjectUniqueID"),
                    "subjectUniqueID present but version 1",
                );
                res &= !report(l, diagnostic);
            }
        }
        // extensions require v3
        if !item.extensions().is_empty() && item.version != X509Version::V3 {
            let diagnostic = Diagnostic::new(
                DiagnosticCode::ExtensionsRequireV3,
                DiagnosticLocation::Field("tbsCertificate.extensions"),
                "Extensions present but version is not 3",
            );
            res &= !report(l, diagnostic);
        }
        // check for parse errors or unsupported extensions
        // RFC 5280 4.2: "if a certificate contains a critical extension that
        // is not recognized, it MUST be rejected"
        for (index, ext) in item.extensions().iter().enumerate() {
            let (extension, critical) = extension_ref(item.extensions(), index);
            if let ParsedExtension::UnsupportedExtension { .. } = &ext.parsed_extension {
                if critical {
                    let diagnostic = Diagnostic::new(
                        DiagnosticCode::UnsupportedCriticalExtension,
                        DiagnosticLocation::Extension(extension.clone()),
                        format!("Unsupported critical extension {}", ext.oid),
                    );
                    res &= !report(l, diagnostic);
                } else {
                    let diagnostic = Diagnostic::new(
                        DiagnosticCode::UnsupportedExtension,
                        DiagnosticLocation::Extension(extension.clone()),
                        format!("Unsupported extension {}", ext.oid),
                    );
                    res &= !report(l, diagnostic);
                }
            }
            if let ParsedExtension::ParseError { error } = &ext.parsed_extension {
                let diagnostic = Diagnostic::new(
                    DiagnosticCode::ExtensionParseError,
                    DiagnosticLocation::Extension(extension),
                    format!("Parse error in extension {}: {}", ext.oid, error),
                );
                res &= !report(l, diagnostic);
            }
        }
        // subject/SAN consistency (RFC 5280 4.1.2.6 and 4.2.1.6)
        res &= validate_subject_alternative_name_consistency(item, l);
        res
    }
}

/// Validate the character sets of the `subject` and `issuer` names.
fn validate_subject_and_issuer_name<L: Logger>(item: &TbsCertificate<'_>, l: &'_ mut L) -> bool {
    super::name::validate_name(&item.subject, Some(NameKind::Subject), l)
        & super::name::validate_name(&item.issuer, Some(NameKind::Issuer), l)
}

/// Check that an empty subject is only allowed when a critical
/// `subjectAltName` extension is present (RFC 5280 4.1.2.6, 4.2.1.6).
fn validate_subject_alternative_name_consistency<L: Logger>(
    item: &TbsCertificate<'_>,
    l: &'_ mut L,
) -> bool {
    if item.subject.iter_attributes().next().is_some() {
        return true;
    }
    let mut res = true;
    // find the (first) subjectAltName extension, and check if it is empty
    let san = item.extensions().iter().enumerate().find(|(_, ext)| {
        matches!(
            ext.parsed_extension(),
            ParsedExtension::SubjectAlternativeName(_)
        )
    });
    match san {
        None => {
            let diagnostic = Diagnostic::new(
                DiagnosticCode::SubjectEmptyWithoutSan,
                DiagnosticLocation::Field("tbsCertificate.subject"),
                "Subject name is empty, but no subjectAltName extension is present",
            );
            res &= !report(l, diagnostic);
        }
        Some((index, ext)) => {
            let (extension, critical) = extension_ref(item.extensions(), index);
            let empty = match ext.parsed_extension() {
                ParsedExtension::SubjectAlternativeName(san) => {
                    san.general_names().next().is_none()
                }
                _ => false,
            };
            // RFC 5280 4.2.1.6: an empty subject is only allowed if the
            // subjectAltName extension is present *and* critical. An empty
            // extension is not a valid alternative, so this second check is
            // required.
            if !critical || empty {
                let message = if empty {
                    "Subject name is empty, and the subjectAltName extension is empty"
                } else {
                    "Subject name is empty, but the subjectAltName extension is not critical"
                };
                let diagnostic = Diagnostic::new(
                    DiagnosticCode::SubjectEmptySanNotCritical,
                    DiagnosticLocation::Extension(extension),
                    message,
                );
                res &= !report(l, diagnostic);
            }
        }
    }
    res
}

#[derive(Debug, Default)]
pub struct X509PublicKeyValidator;

impl<'a> Validator<'a> for X509PublicKeyValidator {
    type Item = SubjectPublicKeyInfo<'a>;

    fn validate<L: Logger>(&self, item: &'a Self::Item, l: &'_ mut L) -> bool {
        let mut res = true;
        let location = DiagnosticLocation::Field("tbsCertificate.subjectPublicKeyInfo");
        match item.parsed() {
            Ok(PublicKey::RSA(rsa)) => {
                if rsa.modulus[0] & 0x80 != 0 {
                    let diagnostic = Diagnostic::new(
                        DiagnosticCode::PublicKeyRsaModulusNegative,
                        location.clone(),
                        "Public key: (RSA) modulus is negative",
                    );
                    res &= !report(l, diagnostic);
                }
                if rsa.exponent[0] & 0x80 != 0 {
                    let diagnostic = Diagnostic::new(
                        DiagnosticCode::PublicKeyRsaExponentNegative,
                        location.clone(),
                        "Public key: (RSA) exponent is negative",
                    );
                    res &= !report(l, diagnostic);
                }
            }
            Ok(PublicKey::Unknown(_b)) => {
                let diagnostic = Diagnostic::new(
                    DiagnosticCode::PublicKeyUnknown,
                    location.clone(),
                    "Unknown public key type",
                );
                res &= !report(l, diagnostic);
            }
            Ok(_) => {}
            Err(_) => {
                let diagnostic = Diagnostic::new(
                    DiagnosticCode::PublicKeyInvalid,
                    location.clone(),
                    "Invalid public key",
                );
                res &= !report(l, diagnostic);
            }
        }
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prelude::*;
    use crate::validate::Severity;

    #[test]
    fn validate_unsupported_noncritical_extension_warns() {
        let der = include_bytes!("../../assets/unsupported_noncritical_ext.der");
        let (_, cert) = X509Certificate::from_der(der).expect("could not parse certificate");
        let mut logger = VecLogger::default();
        let res = TbsCertificateStructureValidator.validate(&cert.tbs_certificate, &mut logger);

        // Unsupported non-critical extension should produce a warning but not fail
        assert!(
            res,
            "validator should return true for non-critical unsupported extension"
        );
        assert!(
            logger
                .warnings()
                .iter()
                .any(|w| w.contains("Unsupported extension")),
            "expected warning about unsupported extension, got: {:?}",
            logger.warnings()
        );
        assert!(
            !logger
                .errors()
                .iter()
                .any(|e| e.contains("Unsupported critical extension")),
            "should not have critical extension error for non-critical extension"
        );
        assert!(
            logger
                .diagnostics()
                .iter()
                .any(|d| d.code == DiagnosticCode::UnsupportedExtension),
            "expected a diagnostic with code UnsupportedExtension, got: {:?}",
            logger.diagnostics()
        );
    }

    #[test]
    fn validate_unsupported_critical_extension_errors() {
        let der = include_bytes!("../../assets/unsupported_critical_ext.der");
        let (_, cert) = X509Certificate::from_der(der).expect("could not parse certificate");
        let mut logger = VecLogger::default();
        let res = TbsCertificateStructureValidator.validate(&cert.tbs_certificate, &mut logger);

        // Unsupported critical extension must cause validation failure per RFC 5280 4.2
        assert!(
            !res,
            "validator should return false for critical unsupported extension"
        );
        assert!(
            logger
                .errors()
                .iter()
                .any(|e| e.contains("Unsupported critical extension")),
            "expected error about unsupported critical extension, got: {:?}",
            logger.errors()
        );
        let diagnostic = logger
            .diagnostics()
            .iter()
            .find(|d| d.code == DiagnosticCode::UnsupportedCriticalExtension)
            .expect("expected an UnsupportedCriticalExtension diagnostic");
        assert_eq!(diagnostic.severity, Severity::Error);
        assert!(matches!(
            diagnostic.location,
            DiagnosticLocation::Extension(_)
        ));
    }

    #[test]
    fn validate_known_good_certificate() {
        let der = include_bytes!("../../assets/IGC_A.der");
        let (_, cert) = X509Certificate::from_der(der).expect("could not parse certificate");
        let mut logger = VecLogger::default();
        let res = X509StructureValidator.validate(&cert, &mut logger);

        // Known good certificate should pass validation
        assert!(
            res,
            "IGC_A.der should pass validation, errors: {:?}",
            logger.errors()
        );
        assert!(
            !logger
                .errors()
                .iter()
                .any(|e| e.contains("Unsupported critical extension")),
            "known good cert should not have unsupported critical extension errors"
        );
    }
}
