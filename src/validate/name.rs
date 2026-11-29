use crate::validate::*;
use crate::x509::*;
use asn1_rs::Tag;

/// Validate the character set of the attributes of a `Name`.
///
/// `name` is used to qualify the location (`subject` or `issuer`); pass `None`
/// when validating a standalone `Name`.
pub(crate) fn validate_name<L: Logger>(
    item: &X509Name<'_>,
    name: Option<NameKind>,
    l: &'_ mut L,
) -> bool {
    let mut res = true;
    // subject/issuer: verify charsets
    // - wildcards in PrintableString
    // - non-IA5 in IA5String
    for (index, attr) in item.iter_attributes().enumerate() {
        match attr.attr_value().tag() {
            Tag::PrintableString | Tag::Ia5String => {
                let b = attr.attr_value().as_bytes();
                if !b.iter().all(u8::is_ascii) {
                    let diagnostic = Diagnostic::new(
                        DiagnosticCode::NameInvalidCharset,
                        DiagnosticLocation::NameAttribute {
                            name,
                            index,
                            attribute_type: attr.attr_type().to_owned(),
                        },
                        format!(
                            "Invalid charset in X.509 Name, component {}",
                            attr.attr_type()
                        ),
                    );
                    // Historical behavior: charset violations are reported as
                    // warnings, but still invalidate the structure (non-ASCII
                    // bytes are not valid for PrintableString/IA5String).
                    report(l, diagnostic);
                    res = false;
                }
            }
            _ => (),
        }
    }
    res
}

#[derive(Debug)]
pub struct X509NameStructureValidator;

impl<'a> Validator<'a> for X509NameStructureValidator {
    type Item = X509Name<'a>;

    fn validate<L: Logger>(&self, item: &'a Self::Item, l: &'_ mut L) -> bool {
        validate_name(item, None, l)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x509::{AttributeTypeAndValue, RelativeDistinguishedName, X509Name};
    use asn1_rs::{Any, Input, Tag};

    /// Helper to build an X509Name with a single attribute using the given tag and data.
    fn make_name(tag: Tag, data: &[u8]) -> X509Name<'_> {
        X509Name::new(
            vec![RelativeDistinguishedName::new(vec![
                AttributeTypeAndValue::new(
                    asn1_rs::oid!(2.5.4 .3), // commonName
                    Any::from_tag_and_data(tag, data.into()),
                ),
            ])],
            Input::default(),
        )
    }

    #[test]
    fn valid_printable_string_returns_true() {
        let name = make_name(Tag::PrintableString, b"example.com");
        let mut logger = VecLogger::default();
        let result = X509NameStructureValidator.validate(&name, &mut logger);
        assert!(result);
        assert!(logger.warnings().is_empty());
    }

    #[test]
    fn valid_ia5_string_returns_true() {
        let name = make_name(Tag::Ia5String, b"test@example.com");
        let mut logger = VecLogger::default();
        let result = X509NameStructureValidator.validate(&name, &mut logger);
        assert!(result);
        assert!(logger.warnings().is_empty());
    }

    #[test]
    fn non_ascii_printable_string_returns_false() {
        // 0xFF is not valid ASCII
        let name = make_name(Tag::PrintableString, &[0x74, 0x65, 0x73, 0x74, 0xFF]);
        let mut logger = VecLogger::default();
        let result = X509NameStructureValidator.validate(&name, &mut logger);
        assert!(
            !result,
            "validator must return false for non-ASCII bytes in PrintableString"
        );
        assert_eq!(logger.warnings().len(), 1);
        assert!(logger.warnings()[0].contains("Invalid charset"));
        // the diagnostic carries its code and the attribute location
        let diagnostic = &logger.diagnostics()[0];
        assert_eq!(diagnostic.code, DiagnosticCode::NameInvalidCharset);
        assert_eq!(diagnostic.severity, Severity::Warning);
        assert_eq!(
            diagnostic.location,
            DiagnosticLocation::NameAttribute {
                name: None,
                index: 0,
                attribute_type: asn1_rs::oid!(2.5.4 .3),
            }
        );
    }

    #[test]
    fn non_ascii_ia5_string_returns_false() {
        // 0x80 is not valid ASCII
        let name = make_name(Tag::Ia5String, &[0x68, 0x69, 0x80]);
        let mut logger = VecLogger::default();
        let result = X509NameStructureValidator.validate(&name, &mut logger);
        assert!(
            !result,
            "validator must return false for non-ASCII bytes in IA5String"
        );
        assert_eq!(logger.warnings().len(), 1);
        assert!(logger.warnings()[0].contains("Invalid charset"));
    }

    #[test]
    fn utf8_string_is_not_checked() {
        // Non-ASCII in a UTF8String should not trigger the validator (it only checks
        // PrintableString and IA5String).
        let name = make_name(Tag::Utf8String, &[0xC3, 0xA9]); // 'e' with acute accent
        let mut logger = VecLogger::default();
        let result = X509NameStructureValidator.validate(&name, &mut logger);
        assert!(result);
        assert!(logger.warnings().is_empty());
    }
}
