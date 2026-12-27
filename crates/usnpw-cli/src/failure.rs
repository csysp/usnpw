use std::fmt;

/// A failure with a stable code for scripts and agents.
#[derive(Debug)]
pub struct Failure {
    pub code: &'static str,
    pub message: String,
    /// 2 when the request must change, 1 when this computer could not carry it out.
    pub exit: u8,
}

impl Failure {
    pub fn invalid(message: impl Into<String>) -> Self {
        Self { code: "invalid_request", message: message.into(), exit: 2 }
    }

    pub fn environment(code: &'static str, message: impl Into<String>) -> Self {
        Self { code, message: message.into(), exit: 1 }
    }
}

impl From<usnpw_core::Error> for Failure {
    fn from(error: usnpw_core::Error) -> Self {
        let exit = if error.kind() == usnpw_core::ErrorKind::RandomSource { 1 } else { 2 };
        Self { code: error.kind().code(), message: error.to_string(), exit }
    }
}

impl From<std::io::Error> for Failure {
    fn from(error: std::io::Error) -> Self {
        Self::environment("output_failed", error.to_string())
    }
}

impl From<usnpw_clipboard::Error> for Failure {
    fn from(error: usnpw_clipboard::Error) -> Self {
        Self::environment("clipboard_unavailable", error.to_string())
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}
