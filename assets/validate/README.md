# Validation fixtures

Certificates used by `tests/validate.rs` to exercise the structured validation
diagnostics. They are signed by a small throw-away CA, so the issuer name is
valid and only the subject/SAN combination under test differs.

All fixtures are leaves with an **empty subject**:

| File                   | Subject alternative name | Expected |
| ---------------------- | ------------------------ | -------- |
| `leaf_nosan.der`       | absent                   | rejected (`x509-subject-001`) |
| `leaf_san_nocrit.der`  | present, not critical    | rejected (`x509-subject-002`) |
| `leaf_san_crit.der`    | present, critical        | accepted |

RFC 5280 4.1.2.6 allows an empty subject only if `subjectAltName` is present
and critical, which is exactly what these three fixtures distinguish.

Regenerate with `./gen_validate_fixtures.sh` (requires the `openssl` CLI).
