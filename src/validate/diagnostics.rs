//! Structured validation diagnostics.
//!
//! Each diagnostic reported by the validators has:
//! - a stable [`DiagnosticCode`] (the code string never changes between releases),
//! - a [`Severity`] (`Warning` or `Error`),
//! - a [`DiagnosticLocation`] pointing at the certificate field, extension or
//!   extension entry that raised the issue,
//! - a human-readable message.
//!
//! The plain string API ([`Logger::warn`](crate::validate::Logger::warn) and
//! [`Logger::err`](crate::validate::Logger::err)) still receives these
//! diagnostics formatted as text, so existing loggers keep working.

use std::fmt;

use asn1_rs::Oid;

/// Severity of a validation diagnostic.
///
/// `Error` diagnostics make the validator return `false` (validation failed),
/// while `Warning` diagnostics do not change the validation result.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// The certificate violates a recommendation, but is still usable.
    Warning,
    /// The certificate violates a requirement, and validation fails.
    Error,
}

impl Severity {
    /// Return a stable lower-case name (`"warning"` or `"error"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Severity::Warning => "warning",
            Severity::Error => "error",
        }
    }

    /// Return the one-letter identifier used by the legacy logger output.
    pub const fn letter(self) -> char {
        match self {
            Severity::Warning => 'W',
            Severity::Error => 'E',
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Stable code identifying a validation diagnostic.
///
/// The [`DiagnosticCode::as_str`] value is part of the public API: it is
/// intended to be used as a key (for example by a front-end grouping
/// diagnostics by category or by exact code). It never changes once released.
///
/// The prefix of a code (`x509-<category>-<number>`) can be used to group
/// diagnostics, see [`DiagnosticCode::category`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiagnosticCode {
    // TBSCertificate structure
    InvalidVersion,
    SerialEmpty,
    SerialNegative,
    SerialLeadingZeroes,
    IssuerEmpty,
    ValidityOrderInvalid,
    TimeEncoding,
    UniqueIdentifierInV1,
    ExtensionsRequireV3,
    SignatureAlgorithmMismatch,
    PublicKeyInvalid,
    PublicKeyRsaModulusNegative,
    PublicKeyRsaExponentNegative,
    PublicKeyUnknown,
    NameInvalidCharset,

    // Extensions
    DuplicateExtension,
    ExtensionCriticality,
    UnsupportedCriticalExtension,
    UnsupportedExtension,
    ExtensionParseError,

    // Individual extensions
    KeyUsageEmpty,
    KeyUsageAgreementBitsNotSet,
    SubjectAltNameEmpty,
    SubjectAltNameInvalidCharset,
    SubjectAltNameIpAddressLength,
    CertificatePoliciesDuplicate,
    AuthorityKeyIdentifierPartial,
    BasicConstraintsPathLenWithoutCa,
    ExtendedKeyUsageEmpty,

    // Subject / Subject Alternative Name consistency
    SubjectEmptyWithoutSan,
    SubjectEmptySanNotCritical,

    // Cross-extension conflicts
    BasicConstraintsNotCaWithKeyCertSign,
    BasicConstraintsCaWithoutKeyCertSign,
    CaOnlyExtensionInNonCaCertificate,
}

impl DiagnosticCode {
    /// All the diagnostic codes currently defined.
    pub const ALL: &'static [DiagnosticCode] = &[
        DiagnosticCode::InvalidVersion,
        DiagnosticCode::SerialEmpty,
        DiagnosticCode::SerialNegative,
        DiagnosticCode::SerialLeadingZeroes,
        DiagnosticCode::IssuerEmpty,
        DiagnosticCode::ValidityOrderInvalid,
        DiagnosticCode::TimeEncoding,
        DiagnosticCode::UniqueIdentifierInV1,
        DiagnosticCode::ExtensionsRequireV3,
        DiagnosticCode::SignatureAlgorithmMismatch,
        DiagnosticCode::PublicKeyInvalid,
        DiagnosticCode::PublicKeyRsaModulusNegative,
        DiagnosticCode::PublicKeyRsaExponentNegative,
        DiagnosticCode::PublicKeyUnknown,
        DiagnosticCode::NameInvalidCharset,
        DiagnosticCode::DuplicateExtension,
        DiagnosticCode::ExtensionCriticality,
        DiagnosticCode::UnsupportedCriticalExtension,
        DiagnosticCode::UnsupportedExtension,
        DiagnosticCode::ExtensionParseError,
        DiagnosticCode::KeyUsageEmpty,
        DiagnosticCode::KeyUsageAgreementBitsNotSet,
        DiagnosticCode::SubjectAltNameEmpty,
        DiagnosticCode::SubjectAltNameInvalidCharset,
        DiagnosticCode::SubjectAltNameIpAddressLength,
        DiagnosticCode::CertificatePoliciesDuplicate,
        DiagnosticCode::AuthorityKeyIdentifierPartial,
        DiagnosticCode::BasicConstraintsPathLenWithoutCa,
        DiagnosticCode::ExtendedKeyUsageEmpty,
        DiagnosticCode::SubjectEmptyWithoutSan,
        DiagnosticCode::SubjectEmptySanNotCritical,
        DiagnosticCode::BasicConstraintsNotCaWithKeyCertSign,
        DiagnosticCode::BasicConstraintsCaWithoutKeyCertSign,
        DiagnosticCode::CaOnlyExtensionInNonCaCertificate,
    ];

    /// Return the stable code string, for example `"x509-key-usage-001"`.
    pub const fn as_str(self) -> &'static str {
        match self {
            DiagnosticCode::InvalidVersion => "x509-version-001",
            DiagnosticCode::SerialEmpty => "x509-serial-001",
            DiagnosticCode::SerialNegative => "x509-serial-002",
            DiagnosticCode::SerialLeadingZeroes => "x509-serial-003",
            DiagnosticCode::IssuerEmpty => "x509-name-001",
            DiagnosticCode::NameInvalidCharset => "x509-name-002",
            DiagnosticCode::ValidityOrderInvalid => "x509-validity-001",
            DiagnosticCode::TimeEncoding => "x509-time-001",
            DiagnosticCode::UniqueIdentifierInV1 => "x509-unique-id-001",
            DiagnosticCode::ExtensionsRequireV3 => "x509-extensions-001",
            DiagnosticCode::SignatureAlgorithmMismatch => "x509-signature-001",
            DiagnosticCode::PublicKeyInvalid => "x509-public-key-001",
            DiagnosticCode::PublicKeyRsaModulusNegative => "x509-public-key-002",
            DiagnosticCode::PublicKeyRsaExponentNegative => "x509-public-key-003",
            DiagnosticCode::PublicKeyUnknown => "x509-public-key-004",
            DiagnosticCode::DuplicateExtension => "x509-extensions-002",
            DiagnosticCode::ExtensionCriticality => "x509-extensions-003",
            DiagnosticCode::UnsupportedCriticalExtension => "x509-extensions-004",
            DiagnosticCode::UnsupportedExtension => "x509-extensions-005",
            DiagnosticCode::ExtensionParseError => "x509-extensions-006",
            DiagnosticCode::KeyUsageEmpty => "x509-key-usage-001",
            DiagnosticCode::KeyUsageAgreementBitsNotSet => "x509-key-usage-002",
            DiagnosticCode::SubjectAltNameEmpty => "x509-san-001",
            DiagnosticCode::SubjectAltNameInvalidCharset => "x509-san-002",
            DiagnosticCode::SubjectAltNameIpAddressLength => "x509-san-003",
            DiagnosticCode::CertificatePoliciesDuplicate => "x509-policy-001",
            DiagnosticCode::AuthorityKeyIdentifierPartial => "x509-aki-001",
            DiagnosticCode::BasicConstraintsPathLenWithoutCa => "x509-basic-constraints-001",
            DiagnosticCode::ExtendedKeyUsageEmpty => "x509-eku-001",
            DiagnosticCode::SubjectEmptyWithoutSan => "x509-subject-001",
            DiagnosticCode::SubjectEmptySanNotCritical => "x509-subject-002",
            DiagnosticCode::BasicConstraintsNotCaWithKeyCertSign => "x509-combination-001",
            DiagnosticCode::BasicConstraintsCaWithoutKeyCertSign => "x509-combination-002",
            DiagnosticCode::CaOnlyExtensionInNonCaCertificate => "x509-combination-003",
        }
    }

    /// Return the category of the diagnostic (the middle component of the code).
    pub const fn category(self) -> &'static str {
        match self {
            DiagnosticCode::InvalidVersion => "version",
            DiagnosticCode::SerialEmpty
            | DiagnosticCode::SerialNegative
            | DiagnosticCode::SerialLeadingZeroes => "serial",
            DiagnosticCode::IssuerEmpty | DiagnosticCode::NameInvalidCharset => "name",
            DiagnosticCode::ValidityOrderInvalid => "validity",
            DiagnosticCode::TimeEncoding => "time",
            DiagnosticCode::UniqueIdentifierInV1 => "unique-id",
            DiagnosticCode::ExtensionsRequireV3
            | DiagnosticCode::DuplicateExtension
            | DiagnosticCode::ExtensionCriticality
            | DiagnosticCode::UnsupportedCriticalExtension
            | DiagnosticCode::UnsupportedExtension
            | DiagnosticCode::ExtensionParseError => "extensions",
            DiagnosticCode::SignatureAlgorithmMismatch => "signature",
            DiagnosticCode::PublicKeyInvalid
            | DiagnosticCode::PublicKeyRsaModulusNegative
            | DiagnosticCode::PublicKeyRsaExponentNegative
            | DiagnosticCode::PublicKeyUnknown => "public-key",
            DiagnosticCode::KeyUsageEmpty | DiagnosticCode::KeyUsageAgreementBitsNotSet => {
                "key-usage"
            }
            DiagnosticCode::SubjectAltNameEmpty
            | DiagnosticCode::SubjectAltNameInvalidCharset
            | DiagnosticCode::SubjectAltNameIpAddressLength => "san",
            DiagnosticCode::CertificatePoliciesDuplicate => "policy",
            DiagnosticCode::AuthorityKeyIdentifierPartial => "aki",
            DiagnosticCode::BasicConstraintsPathLenWithoutCa => "basic-constraints",
            DiagnosticCode::ExtendedKeyUsageEmpty => "eku",
            DiagnosticCode::SubjectEmptyWithoutSan | DiagnosticCode::SubjectEmptySanNotCritical => {
                "subject"
            }
            DiagnosticCode::BasicConstraintsNotCaWithKeyCertSign
            | DiagnosticCode::BasicConstraintsCaWithoutKeyCertSign
            | DiagnosticCode::CaOnlyExtensionInNonCaCertificate => "combination",
        }
    }

    /// Return the default severity of this diagnostic.
    pub const fn default_severity(self) -> Severity {
        match self {
            DiagnosticCode::SerialNegative
            | DiagnosticCode::SerialLeadingZeroes
            | DiagnosticCode::TimeEncoding
            | DiagnosticCode::UniqueIdentifierInV1
            | DiagnosticCode::PublicKeyRsaModulusNegative
            | DiagnosticCode::PublicKeyRsaExponentNegative
            | DiagnosticCode::PublicKeyUnknown
            | DiagnosticCode::NameInvalidCharset
            | DiagnosticCode::UnsupportedExtension
            | DiagnosticCode::SubjectAltNameInvalidCharset
            | DiagnosticCode::KeyUsageAgreementBitsNotSet
            | DiagnosticCode::AuthorityKeyIdentifierPartial
            | DiagnosticCode::BasicConstraintsCaWithoutKeyCertSign
            | DiagnosticCode::CaOnlyExtensionInNonCaCertificate => Severity::Warning,
            _ => Severity::Error,
        }
    }
}

impl fmt::Display for DiagnosticCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Which `Name` field a diagnostic refers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NameKind {
    /// The certificate subject
    Subject,
    /// The certificate issuer
    Issuer,
}

impl fmt::Display for NameKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            NameKind::Subject => "subject",
            NameKind::Issuer => "issuer",
        })
    }
}

/// Reference to an extension by its position in the extensions sequence
/// (zero-based, in encoding order) and its OID.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ExtensionRef {
    /// Zero-based index of the extension in the extensions sequence
    pub index: usize,
    /// OID of the extension
    pub oid: Oid<'static>,
}

impl ExtensionRef {
    /// Build a reference from an index and an OID (the OID is copied).
    pub fn new(index: usize, oid: &Oid<'_>) -> Self {
        ExtensionRef {
            index,
            oid: oid.to_owned(),
        }
    }
}

impl fmt::Display for ExtensionRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "extension #{} ({})", self.index, self.oid)
    }
}

/// Location of the certificate element that raised a diagnostic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiagnosticLocation {
    /// The diagnostic applies to the whole certificate
    Certificate,
    /// A named field of the certificate, for example
    /// `"tbsCertificate.validity.notBefore"`
    Field(&'static str),
    /// An attribute of the subject or issuer `Name`
    NameAttribute {
        /// Subject or issuer (`None` if the `Name` was validated standalone)
        name: Option<NameKind>,
        /// Zero-based index of the attribute in the name
        index: usize,
        /// Attribute type (for example `2.5.4.3` for `commonName`)
        attribute_type: Oid<'static>,
    },
    /// An extension, identified by its index in the extensions sequence
    Extension(ExtensionRef),
    /// An entry inside an extension (for example the 3rd `GeneralName` of the
    /// subject alternative name extension)
    ExtensionEntry {
        /// The enclosing extension
        extension: ExtensionRef,
        /// Zero-based index of the entry inside the extension
        index: usize,
    },
    /// A conflict between several extensions
    ExtensionConflict {
        /// The extensions taking part in the conflict
        extensions: Vec<ExtensionRef>,
    },
}

impl fmt::Display for DiagnosticLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DiagnosticLocation::Certificate => f.write_str("certificate"),
            DiagnosticLocation::Field(field) => f.write_str(field),
            DiagnosticLocation::NameAttribute {
                name,
                index,
                attribute_type,
            } => match name {
                Some(name) => write!(f, "{name} attribute #{index} ({attribute_type})"),
                None => write!(f, "name attribute #{index} ({attribute_type})"),
            },
            DiagnosticLocation::Extension(extension) => extension.fmt(f),
            DiagnosticLocation::ExtensionEntry { extension, index } => {
                write!(
                    f,
                    "extension #{} ({}) entry #{}",
                    extension.index, extension.oid, index
                )
            }
            DiagnosticLocation::ExtensionConflict { extensions } => {
                f.write_str("extensions ")?;
                for (i, extension) in extensions.iter().enumerate() {
                    if i != 0 {
                        f.write_str(" & ")?;
                    }
                    write!(f, "#{} ({})", extension.index, extension.oid)?;
                }
                Ok(())
            }
        }
    }
}

/// A structured validation diagnostic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    /// Stable code identifying the diagnostic
    pub code: DiagnosticCode,
    /// Severity of the diagnostic
    pub severity: Severity,
    /// Certificate element that raised the diagnostic
    pub location: DiagnosticLocation,
    /// Human-readable description
    pub message: String,
}

impl Diagnostic {
    /// Build a diagnostic, using the default severity of `code`.
    pub fn new(
        code: DiagnosticCode,
        location: DiagnosticLocation,
        message: impl Into<String>,
    ) -> Self {
        Diagnostic {
            code,
            severity: code.default_severity(),
            location,
            message: message.into(),
        }
    }

    /// Build a diagnostic with an explicit severity.
    pub fn with_severity(
        code: DiagnosticCode,
        severity: Severity,
        location: DiagnosticLocation,
        message: impl Into<String>,
    ) -> Self {
        Diagnostic {
            code,
            severity,
            location,
            message: message.into(),
        }
    }
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {} (at {})", self.code, self.message, self.location)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostic_codes_are_unique() {
        let mut codes = std::collections::HashSet::new();
        for code in DiagnosticCode::ALL {
            assert!(
                codes.insert(code.as_str()),
                "duplicate diagnostic code {}",
                code.as_str()
            );
            assert!(
                code.as_str()
                    .starts_with(&format!("x509-{}-", code.category())),
                "code {} and category {} disagree",
                code.as_str(),
                code.category()
            );
        }
    }

    #[test]
    fn diagnostic_display_contains_code_and_location() {
        let d = Diagnostic::new(
            DiagnosticCode::KeyUsageEmpty,
            DiagnosticLocation::Extension(ExtensionRef {
                index: 4,
                oid: Oid::from(&[2, 5, 29, 15]).unwrap(),
            }),
            "KeyUsage: all flags are set to 0",
        );
        assert_eq!(d.severity, Severity::Error);
        assert_eq!(
            d.to_string(),
            "x509-key-usage-001: KeyUsage: all flags are set to 0 (at extension #4 (2.5.29.15))"
        );
    }
}
