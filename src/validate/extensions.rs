use crate::extensions::*;
use crate::validate::*;
use asn1_rs::Oid;
use std::collections::HashMap;

// extra-pedantic checks

const WARN_SHOULD_BE_CRITICAL: bool = false;

/// Build the location of an extension entry.
fn entry_location(extension: &ExtensionRef, index: usize) -> DiagnosticLocation {
    DiagnosticLocation::ExtensionEntry {
        extension: extension.clone(),
        index,
    }
}

/// Check that the extension is (or is not) marked critical, as required by the RFC.
fn check_criticality<L: Logger>(
    l: &mut L,
    extension: &ExtensionRef,
    critical: bool,
    must_be_critical: bool,
    name: &str,
) -> bool {
    if must_be_critical && !critical {
        report(
            l,
            Diagnostic::new(
                DiagnosticCode::ExtensionCriticality,
                DiagnosticLocation::Extension(extension.clone()),
                format!("Extension {name} MUST be critical, but is not"),
            ),
        )
    } else if !must_be_critical && critical {
        report(
            l,
            Diagnostic::new(
                DiagnosticCode::ExtensionCriticality,
                DiagnosticLocation::Extension(extension.clone()),
                format!("Extension {name} MUST NOT be critical, but is"),
            ),
        )
    } else {
        false
    }
}

/// Check that the extension is (or is not) marked critical, as a recommendation.
fn check_criticality_should<L: Logger>(
    l: &mut L,
    extension: &ExtensionRef,
    critical: bool,
    should_be_critical: bool,
    name: &str,
) {
    if !WARN_SHOULD_BE_CRITICAL {
        return;
    }
    if should_be_critical && !critical {
        report(
            l,
            Diagnostic::new(
                DiagnosticCode::ExtensionCriticality,
                DiagnosticLocation::Extension(extension.clone()),
                format!("Extension {name} SHOULD be critical, but is not"),
            ),
        );
    } else if !should_be_critical && critical {
        report(
            l,
            Diagnostic::new(
                DiagnosticCode::ExtensionCriticality,
                DiagnosticLocation::Extension(extension.clone()),
                format!("Extension {name} SHOULD NOT be critical, but is"),
            ),
        );
    }
}

/// Return `true` if the extension is restricted to CA certificates.
fn is_ca_only_extension(ext: &X509Extension<'_>) -> bool {
    matches!(
        ext.parsed_extension(),
        ParsedExtension::NameConstraints(_)
            | ParsedExtension::PolicyConstraints(_)
            | ParsedExtension::PolicyMappings(_)
            | ParsedExtension::InhibitAnyPolicy(_)
    )
}

#[derive(Debug)]
pub struct X509ExtensionsValidator;

impl<'a> Validator<'a> for X509ExtensionsValidator {
    type Item = &'a [X509Extension<'a>];

    // Tell clippy to _not_ suggest merging a long `if` check into an already long pattern match
    #[expect(clippy::collapsible_match)]
    fn validate<L: Logger>(&self, item: &'a Self::Item, l: &'_ mut L) -> bool {
        let mut res = true;
        // check for duplicate extensions
        {
            let mut m: HashMap<&Oid, usize> = HashMap::new();
            for (index, ext) in item.iter().enumerate() {
                if let Some(&first) = m.get(&ext.oid) {
                    let diagnostic = Diagnostic::new(
                        DiagnosticCode::DuplicateExtension,
                        DiagnosticLocation::ExtensionConflict {
                            extensions: vec![
                                ExtensionRef::new(first, &ext.oid),
                                ExtensionRef::new(index, &ext.oid),
                            ],
                        },
                        format!("Duplicate extension {}", ext.oid),
                    );
                    res &= !report(l, diagnostic);
                } else {
                    m.insert(&ext.oid, index);
                }
            }
        }

        // Per-extension checks, and collect the data needed for cross-extension checks.
        let mut basic_constraints: Option<(ExtensionRef, BasicConstraints)> = None;
        let mut key_usage: Option<(ExtensionRef, KeyUsage)> = None;

        for (index, ext) in item.iter().enumerate() {
            let extension = ExtensionRef::new(index, &ext.oid);
            let location = DiagnosticLocation::Extension(extension.clone());
            // specific extension checks
            match ext.parsed_extension() {
                ParsedExtension::AuthorityKeyIdentifier(aki) => {
                    // Conforming CAs MUST mark this extension as non-critical
                    res &= !check_criticality(l, &extension, ext.critical, false, "AKI");
                    // issuer or serial is present must be either both present or both absent
                    if aki.authority_cert_issuer.is_some() ^ aki.authority_cert_serial.is_some() {
                        res &= !report(
                            l,
                            Diagnostic::new(
                                DiagnosticCode::AuthorityKeyIdentifierPartial,
                                location.clone(),
                                "AKI: only one of Issuer and Serial is present",
                            ),
                        );
                    }
                }
                ParsedExtension::CertificatePolicies(policies) => {
                    // A certificate policy OID MUST NOT appear more than once in a
                    // certificate policies extension.
                    let mut policy_oids = std::collections::HashSet::new();
                    for (policy_index, policy_info) in policies.iter().enumerate() {
                        if policy_oids.contains(&policy_info.policy_id) {
                            let diagnostic = Diagnostic::new(
                                DiagnosticCode::CertificatePoliciesDuplicate,
                                entry_location(&extension, policy_index),
                                format!(
                                    "Certificate Policies: duplicate policy {}",
                                    policy_info.policy_id
                                ),
                            );
                            res &= !report(l, diagnostic);
                        } else {
                            policy_oids.insert(policy_info.policy_id.clone());
                        }
                    }
                }
                ParsedExtension::KeyUsage(ku) => {
                    // SHOULD be critical
                    check_criticality_should(l, &extension, ext.critical, true, "KeyUsage");
                    // When the keyUsage extension appears in a certificate, at least one of the bits
                    // MUST be set to 1.
                    if ku.flags == 0 {
                        let diagnostic = Diagnostic::new(
                            DiagnosticCode::KeyUsageEmpty,
                            location.clone(),
                            "KeyUsage: all flags are set to 0",
                        );
                        res &= !report(l, diagnostic);
                    }
                    // The meaning of encipherOnly/decipherOnly is undefined without keyAgreement
                    if (ku.encipher_only() || ku.decipher_only()) && !ku.key_agreement() {
                        let diagnostic = Diagnostic::new(
                            DiagnosticCode::KeyUsageAgreementBitsNotSet,
                            location.clone(),
                            "KeyUsage: encipherOnly/decipherOnly are set, but keyAgreement is not",
                        );
                        res &= !report(l, diagnostic);
                    }
                    key_usage = Some((extension.clone(), *ku));
                }
                ParsedExtension::SubjectAlternativeName(san) => {
                    // SHOULD be non-critical
                    check_criticality_should(l, &extension, ext.critical, false, "SubjectAltName");
                    // GeneralNames ::= SEQUENCE SIZE (1..MAX) OF GeneralName
                    if san.general_names().next().is_none() {
                        let diagnostic = Diagnostic::new(
                            DiagnosticCode::SubjectAltNameEmpty,
                            location.clone(),
                            "Subject Alternative Name: extension is empty",
                        );
                        res &= !report(l, diagnostic);
                    }
                    for (name_index, name) in san.general_names().enumerate() {
                        match name {
                            GeneralName::DNSName(ref s) | GeneralName::RFC822Name(ref s) => {
                                // should be an ia5string
                                if !s.as_bytes().iter().all(u8::is_ascii) {
                                    let diagnostic = Diagnostic::new(
                                        DiagnosticCode::SubjectAltNameInvalidCharset,
                                        entry_location(&extension, name_index),
                                        format!("Invalid charset in 'SAN' entry '{s}'"),
                                    );
                                    res &= !report(l, diagnostic);
                                }
                            }
                            GeneralName::IPAddress(b) => {
                                if b.len() != 4 && b.len() != 16 {
                                    let diagnostic = Diagnostic::new(
                                        DiagnosticCode::SubjectAltNameIpAddressLength,
                                        entry_location(&extension, name_index),
                                        format!(
                                            "Invalid length for IP address entry ({} bytes, expected 4 or 16)",
                                            b.len()
                                        ),
                                    );
                                    res &= !report(l, diagnostic);
                                }
                            }
                            _ => (),
                        }
                    }
                }
                ParsedExtension::BasicConstraints(bc) => {
                    // "CAs MUST NOT include the pathLenConstraint field unless the cA
                    // boolean is asserted"
                    if bc.path_len_constraint.is_some() && !bc.ca {
                        let diagnostic = Diagnostic::new(
                            DiagnosticCode::BasicConstraintsPathLenWithoutCa,
                            location.clone(),
                            "Basic Constraints: pathLenConstraint is present, but CA is FALSE",
                        );
                        res &= !report(l, diagnostic);
                    }
                    basic_constraints = Some((extension.clone(), bc.clone()));
                }
                ParsedExtension::ExtendedKeyUsage(eku) => {
                    // ExtKeyUsageSyntax ::= SEQUENCE SIZE (1..MAX) OF KeyPurposeId
                    if !eku.any
                        && !eku.server_auth
                        && !eku.client_auth
                        && !eku.code_signing
                        && !eku.email_protection
                        && !eku.time_stamping
                        && !eku.ocsp_signing
                        && eku.other.is_empty()
                    {
                        let diagnostic = Diagnostic::new(
                            DiagnosticCode::ExtendedKeyUsageEmpty,
                            location.clone(),
                            "Extended Key Usage: extension is empty",
                        );
                        res &= !report(l, diagnostic);
                    }
                }
                _ => (),
            }
        }

        // Cross-extension checks
        let ca = basic_constraints.as_ref().map(|(_, bc)| bc.ca);
        // "If the keyCertSign bit is asserted, then the cA bit in the basic constraints
        // extension MUST also be asserted."
        if let Some((ku_extension, ku)) = key_usage.as_ref() {
            if ku.key_cert_sign() && ca != Some(true) {
                let mut extensions = vec![ku_extension.clone()];
                if let Some((bc_extension, _)) = basic_constraints.as_ref() {
                    extensions.push(bc_extension.clone());
                }
                let diagnostic = Diagnostic::new(
                    DiagnosticCode::BasicConstraintsNotCaWithKeyCertSign,
                    DiagnosticLocation::ExtensionConflict { extensions },
                    "KeyUsage: keyCertSign is set, but the certificate is not a CA (basic constraints cA is not TRUE)",
                );
                res &= !report(l, diagnostic);
            }
            if ca == Some(true) && !ku.key_cert_sign() {
                let mut extensions = vec![ku_extension.clone()];
                if let Some((bc_extension, _)) = basic_constraints.as_ref() {
                    extensions.push(bc_extension.clone());
                }
                let diagnostic = Diagnostic::new(
                    DiagnosticCode::BasicConstraintsCaWithoutKeyCertSign,
                    DiagnosticLocation::ExtensionConflict { extensions },
                    "KeyUsage: certificate is a CA, but keyCertSign is not set",
                );
                res &= !report(l, diagnostic);
            }
        }
        // CA-only extensions must not appear in a certificate which is not a CA
        if ca != Some(true) {
            for (index, ext) in item.iter().enumerate() {
                if is_ca_only_extension(ext) {
                    let diagnostic = Diagnostic::new(
                        DiagnosticCode::CaOnlyExtensionInNonCaCertificate,
                        DiagnosticLocation::Extension(ExtensionRef::new(index, &ext.oid)),
                        format!(
                            "Extension {} is only valid for CA certificates, but this certificate is not a CA",
                            ext.oid
                        ),
                    );
                    res &= !report(l, diagnostic);
                }
            }
        }

        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::certificate::X509Certificate;
    use crate::prelude::FromDer;

    fn validate_der(der: &[u8]) -> (bool, VecLogger) {
        let (_, cert) = X509Certificate::from_der(der).expect("could not parse certificate");
        let mut logger = VecLogger::default();
        let res = X509Validator::validate_extensions(&cert, &mut logger);
        (res, logger)
    }

    /// Run the extension validator on all extensions of `cert`.
    struct X509Validator;
    impl X509Validator {
        fn validate_extensions(cert: &X509Certificate<'_>, l: &mut VecLogger) -> bool {
            X509ExtensionsValidator.validate(&cert.extensions(), l)
        }
    }

    #[test]
    fn duplicate_extension_is_reported_with_both_locations() {
        // `unique_ids.der` has no duplicate, use a constructed extension list instead
        let oid = asn1_rs::oid!(2.5.29 .15);
        let ext = X509Extension::new(
            oid.clone(),
            false,
            asn1_rs::Input::from(&[]),
            ParsedExtension::KeyUsage(KeyUsage { flags: 1 }),
        );
        let extensions = vec![ext.clone(), ext];
        let mut logger = VecLogger::default();
        let item: &[X509Extension<'_>] = extensions.as_slice();
        let res = X509ExtensionsValidator.validate(&item, &mut logger);
        assert!(!res);
        let diagnostic = logger
            .diagnostics()
            .iter()
            .find(|d| d.code == DiagnosticCode::DuplicateExtension)
            .expect("expected DuplicateExtension diagnostic");
        assert_eq!(
            diagnostic.location,
            DiagnosticLocation::ExtensionConflict {
                extensions: vec![ExtensionRef::new(0, &oid), ExtensionRef::new(1, &oid),],
            }
        );
    }

    #[test]
    fn key_usage_empty_is_an_error() {
        let oid = asn1_rs::oid!(2.5.29 .15);
        let extensions = vec![X509Extension::new(
            oid,
            true,
            asn1_rs::Input::from(&[]),
            ParsedExtension::KeyUsage(KeyUsage { flags: 0 }),
        )];
        let mut logger = VecLogger::default();
        let item: &[X509Extension<'_>] = extensions.as_slice();
        let res = X509ExtensionsValidator.validate(&item, &mut logger);
        // An all-zero key usage must fail validation, not only log an error
        assert!(!res, "res was true, diagnostics: {:?}", logger);
        let diagnostic = logger
            .diagnostics()
            .iter()
            .find(|d| d.code == DiagnosticCode::KeyUsageEmpty)
            .expect("expected KeyUsageEmpty diagnostic");
        assert_eq!(diagnostic.severity, Severity::Error);
    }

    #[test]
    fn key_usage_agreement_bits_without_key_agreement_warn() {
        let oid = asn1_rs::oid!(2.5.29 .15);
        // bit 0 (digitalSignature) and bit 7 (encipherOnly), no keyAgreement
        let flags = 1 | (1 << 7);
        let extensions = vec![X509Extension::new(
            oid,
            true,
            asn1_rs::Input::from(&[]),
            ParsedExtension::KeyUsage(KeyUsage { flags }),
        )];
        let mut logger = VecLogger::default();
        let item: &[X509Extension<'_>] = extensions.as_slice();
        let res = X509ExtensionsValidator.validate(&item, &mut logger);
        assert!(res);
        assert!(logger
            .diagnostics()
            .iter()
            .any(|d| d.code == DiagnosticCode::KeyUsageAgreementBitsNotSet));
    }

    #[test]
    fn non_ca_with_key_cert_sign_is_an_error() {
        // basicConstraints CA:FALSE, keyUsage keyCertSign+cRLSign (as found in
        // certificates produced by misconfigured CAs)
        let bc_oid = asn1_rs::oid!(2.5.29 .19);
        let ku_oid = asn1_rs::oid!(2.5.29 .15);
        let extensions = vec![
            X509Extension::new(
                bc_oid,
                true,
                asn1_rs::Input::from(&[]),
                ParsedExtension::BasicConstraints(BasicConstraints {
                    ca: false,
                    path_len_constraint: None,
                }),
            ),
            X509Extension::new(
                ku_oid,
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
        assert!(
            !res,
            "validation should fail for a non-CA with keyCertSign, diagnostics: {:?}",
            logger.diagnostics()
        );
        let diagnostic = logger
            .diagnostics()
            .iter()
            .find(|d| d.code == DiagnosticCode::BasicConstraintsNotCaWithKeyCertSign)
            .expect("expected BasicConstraintsNotCaWithKeyCertSign diagnostic");
        assert_eq!(diagnostic.severity, Severity::Error);
        assert!(matches!(
            diagnostic.location,
            DiagnosticLocation::ExtensionConflict { .. }
        ));
    }

    #[test]
    fn known_good_certificate_has_no_extension_errors() {
        let der = include_bytes!("../../assets/IGC_A.der");
        let (res, logger) = validate_der(der);
        assert!(res, "IGC_A.der errors: {:?}", logger.errors());
        assert!(logger.errors().is_empty());
    }
}
