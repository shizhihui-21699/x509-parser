use crate::validate::{Diagnostic, Severity};

/// Trait for reporting warnings and errors during validation.
///
/// The historical interface is made of [`Logger::warn`] and [`Logger::err`],
/// which receive a pre-formatted message. Implementors keep working unchanged.
///
/// Validators now report a structured [`Diagnostic`] through
/// [`Logger::diagnostic`]. The default implementation of that method forwards
/// the diagnostic message to `warn` or `err` according to its severity, so
/// string-based loggers still receive every message.
///
/// Implementors that want the structured information (code, severity, location)
/// can override [`Logger::diagnostic`]; see [`VecLogger`].
pub trait Logger {
    /// Record a warning message
    fn warn(&mut self, message: &str);

    /// Record an error message
    fn err(&mut self, message: &str);

    /// Record a structured diagnostic.
    ///
    /// The default implementation calls [`Logger::warn`] or [`Logger::err`] with
    /// the diagnostic message, preserving the historical string output for
    /// loggers which do not support structured diagnostics. Override this method
    /// to also receive the code, severity and location.
    fn diagnostic(&mut self, diagnostic: &Diagnostic) {
        match diagnostic.severity {
            Severity::Warning => self.warn(&diagnostic.message),
            Severity::Error => self.err(&diagnostic.message),
        }
    }
}

/// Report a diagnostic, and return `true` if it is an error.
///
/// Validators use the return value to update their global status:
/// `res &= !report(l, diagnostic)`.
pub(crate) fn report<L: Logger>(l: &mut L, diagnostic: Diagnostic) -> bool {
    let is_error = diagnostic.severity == Severity::Error;
    l.diagnostic(&diagnostic);
    is_error
}

/// Simple Logger for [`Validator`](crate::validate::Validator) trait, storing messages in `Vec`
///
/// Warnings and errors are stored both as formatted strings (for the historical
/// [`VecLogger::warnings`] and [`VecLogger::errors`] accessors) and as
/// structured [`Diagnostic`] values (see [`VecLogger::diagnostics`]).
#[derive(Debug, Default)]
pub struct VecLogger {
    warnings: Vec<String>,
    errors: Vec<String>,
    diagnostics: Vec<Diagnostic>,
}

impl VecLogger {
    /// Get stored warnings, formatted as strings
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Get stored errors, formatted as strings
    pub fn errors(&self) -> &[String] {
        &self.errors
    }

    /// Get all stored diagnostics, with their code, severity and location
    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.diagnostics
    }
}

impl Logger for VecLogger {
    fn warn(&mut self, message: &str) {
        self.warnings.push(message.to_owned())
    }

    fn err(&mut self, message: &str) {
        self.errors.push(message.to_owned())
    }

    fn diagnostic(&mut self, diagnostic: &Diagnostic) {
        match diagnostic.severity {
            Severity::Warning => self.warnings.push(diagnostic.message.clone()),
            Severity::Error => self.errors.push(diagnostic.message.clone()),
        }
        self.diagnostics.push(diagnostic.clone());
    }
}

/// Simple Logger for [`Validator`](crate::validate::Validator) trait, printing messages to `stderr`
#[derive(Debug, Default)]
pub struct StderrLogger;

impl Logger for StderrLogger {
    fn warn(&mut self, message: &str) {
        eprintln!("[W] {message}");
    }

    fn err(&mut self, message: &str) {
        eprintln!("[E] {message}");
    }
}

/// Simple Logger for [`Validator`](crate::validate::Validator) trait, using closures for `warn`/`err`.
#[derive(Debug, Default)]
pub struct CallbackLogger<W, E>
where
    W: FnMut(&str),
    E: FnMut(&str),
{
    warn: W,
    err: E,
}

impl<W, E> CallbackLogger<W, E>
where
    W: FnMut(&str),
    E: FnMut(&str),
{
    pub fn new(warn: W, err: E) -> Self {
        CallbackLogger { warn, err }
    }
}

impl<W, E> Logger for CallbackLogger<W, E>
where
    W: FnMut(&str),
    E: FnMut(&str),
{
    fn warn(&mut self, message: &str) {
        (self.warn)(message);
    }

    fn err(&mut self, message: &str) {
        (self.err)(message);
    }
}
