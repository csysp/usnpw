use crate::failure::Failure;
use serde::Serialize;
use std::io::{self, Write};
use usnpw_core::{PasswordResult, WEAK_ENTROPY_BITS};

/// Raised only when an existing field changes meaning or disappears.
pub const SCHEMA_VERSION: u32 = 1;

/// Every JSON document this program prints on success. Documented in docs/JSON_OUTPUT.md.
#[derive(Serialize)]
pub struct Document<'a> {
    pub schema_version: u32,
    pub kind: &'static str,
    pub results: Vec<Item<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entropy_bits: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quality: Option<&'static str>,
    pub copied: bool,
    pub warnings: Vec<String>,
}

#[derive(Default, Serialize)]
pub struct Item<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scheme: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub separator: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub case_style: Option<&'static str>,
}

#[derive(Serialize)]
struct ErrorDocument<'a> {
    schema_version: u32,
    error: ErrorBody<'a>,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: &'a str,
    message: &'a str,
}

pub fn print_json(document: &impl Serialize) -> Result<(), Failure> {
    let mut out = io::stdout().lock();
    serde_json::to_writer(&mut out, document).map_err(io::Error::from)?;
    writeln!(out)?;
    Ok(out.flush()?)
}

pub fn print_failure(failure: &Failure, json: bool) {
    // Nothing useful is left to do if standard error is closed too.
    let _ = if json {
        let error = ErrorBody { code: failure.code, message: &failure.message };
        let document = ErrorDocument { schema_version: SCHEMA_VERSION, error };
        writeln!(io::stderr(), "{}", serde_json::to_string(&document).unwrap_or_default())
    } else {
        writeln!(io::stderr(), "{failure}")
    };
}

pub fn weak_warnings(result: &PasswordResult) -> Vec<String> {
    if !result.is_weak() {
        return Vec::new();
    }
    vec![format!(
        "weak secret: these settings give about {:.0} bits of entropy; use at least {WEAK_ENTROPY_BITS}",
        result.entropy_bits
    )]
}

/// `128.189` or `128`, as the Python tool printed it.
pub fn bits_text(bits: f64) -> String {
    let text = format!("{bits:.3}");
    text.trim_end_matches('0').trim_end_matches('.').to_owned()
}
