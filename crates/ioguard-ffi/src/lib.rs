//! C-ABI foreign function interface for ioguard.
//!
//! Exposes two functions:
//! - [`ioguard_scan`]: scan text, return heap-allocated Contract-A JSON
//! - [`ioguard_free`]: free a string returned by [`ioguard_scan`]

use std::ffi::{c_char, CStr, CString};

use ioguard_core::{fail_closed_json, Category, Direction, ScanOptions};

// ---------------------------------------------------------------------------
// FFI-facing options struct (deserializable from caller-supplied JSON)
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
struct FfiScanOptions {
    #[serde(default)]
    direction: Option<String>,
    #[serde(default)]
    enabled_categories: Option<Vec<String>>,
    #[serde(default)]
    locale: Option<String>,
    #[serde(default)]
    max_input_bytes: Option<usize>,
    #[serde(default)]
    max_findings_per_rule: Option<usize>,
    /// Replaces the default deployment-delimiter tag names when present.
    #[serde(default)]
    deployment_delimiters: Option<Vec<String>>,
    /// Replaces the default trusted hosts when present.
    #[serde(default)]
    trusted_hosts: Option<Vec<String>>,
    /// Replaces the default high-value target words when present.
    #[serde(default)]
    high_value_targets: Option<Vec<String>>,
}

/// Map a category name to its [`Category`]. Unknown names are an error: a
/// silently dropped name (e.g. a typo like "secrets") would disable that
/// detector and fail open.
fn parse_category(name: &str) -> Result<Category, String> {
    match name {
        "secret" => Ok(Category::Secret),
        "unicode_tags" => Ok(Category::UnicodeTags),
        "zero_width" => Ok(Category::ZeroWidth),
        "bidi" => Ok(Category::Bidi),
        "homoglyph" => Ok(Category::Homoglyph),
        "special_token" => Ok(Category::SpecialToken),
        "control" => Ok(Category::Control),
        _ => Err(format!("unknown category: {name:?}")),
    }
}

impl FfiScanOptions {
    fn into_scan_options(self) -> Result<ScanOptions, String> {
        let direction = match self.direction.as_deref() {
            Some("input") => Direction::Input,
            Some("output") => Direction::Output,
            _ => Direction::Both,
        };

        let enabled_categories = match self.enabled_categories {
            Some(cats) if !cats.is_empty() => cats
                .iter()
                .map(|s| parse_category(s))
                .collect::<Result<Vec<_>, _>>()?,
            _ => ScanOptions::default().enabled_categories,
        };

        let defaults = ScanOptions::default();
        Ok(ScanOptions {
            direction,
            enabled_categories,
            locale: self.locale,
            max_input_bytes: self.max_input_bytes.unwrap_or(defaults.max_input_bytes),
            max_findings_per_rule: self
                .max_findings_per_rule
                .unwrap_or(defaults.max_findings_per_rule),
            deployment_delimiters: self
                .deployment_delimiters
                .unwrap_or(defaults.deployment_delimiters),
            trusted_hosts: self.trusted_hosts.unwrap_or(defaults.trusted_hosts),
            high_value_targets: self
                .high_value_targets
                .unwrap_or(defaults.high_value_targets),
        })
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Convert a Rust `&str` to a heap-allocated C string.
/// Returns null on interior NUL (should never happen with JSON).
fn to_c_string(s: &str) -> *mut c_char {
    match CString::new(s) {
        Ok(cs) => cs.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Parse `opts_json` into `ScanOptions`. NULL, empty, or invalid JSON → defaults
/// (every category enabled). An unknown category name → `Err`.
///
/// # Safety
/// `opts_json` must be either null or a valid pointer to a NUL-terminated C string.
unsafe fn parse_opts(opts_json: *const c_char) -> Result<ScanOptions, String> {
    if opts_json.is_null() {
        return Ok(ScanOptions::default());
    }
    let c_str = unsafe { CStr::from_ptr(opts_json) };
    let bytes = c_str.to_bytes();
    if bytes.is_empty() {
        return Ok(ScanOptions::default());
    }
    match serde_json::from_slice::<FfiScanOptions>(bytes) {
        Ok(ffi_opts) => ffi_opts.into_scan_options(),
        Err(_) => Ok(ScanOptions::default()),
    }
}

// ---------------------------------------------------------------------------
// Public C-ABI
// ---------------------------------------------------------------------------

/// Scan text for prompt-injection and secret-leak indicators.
///
/// # Arguments
/// - `text`: pointer to UTF-8 bytes (not necessarily NUL-terminated).
/// - `len`: number of bytes to read from `text`.
/// - `opts_json`: NUL-terminated JSON string for scan options, or NULL for defaults.
///
/// # Returns
/// A heap-allocated NUL-terminated JSON string (Contract-A schema). Ownership
/// transfers to the caller, who **MUST** free it via [`ioguard_free`].
///
/// Fail-closed conventions — every error carries `"verdict":"block"`:
/// - Invalid UTF-8 → scanned after lossy decoding, plus an
///   `encoding.invalid_utf8` Block finding
/// - NULL `text` with `len == 0` is the empty input (scanned, normally allow)
/// - NULL `text` with `len > 0`, unknown category name in `opts_json`, caught panic, or
///   serialization failure → `{"verdict":"block","findings":[],"stats":{…},"error":"…"}`
/// - NULL is returned only if the response itself cannot be allocated;
///   callers must treat NULL as block.
///
/// # Safety
/// - `text` must be NULL or point to at least `len` readable bytes.
/// - `opts_json` must be NULL or a valid pointer to a NUL-terminated C string.
/// - The returned pointer must be freed exactly once via [`ioguard_free`].
#[no_mangle]
pub unsafe extern "C" fn ioguard_scan(
    text: *const u8,
    len: usize,
    opts_json: *const c_char,
) -> *mut c_char {
    let result = std::panic::catch_unwind(|| {
        // Test-only panic trigger so `catch_unwind` can be verified. Compiled
        // only into this crate's unit tests, never into the shipped library.
        #[cfg(test)]
        if !opts_json.is_null() {
            let cs = unsafe { CStr::from_ptr(opts_json) };
            if cs.to_bytes() == b"__test_panic" {
                panic!("deliberate test panic for FFI boundary verification");
            }
        }

        // NULL text with len 0 is the empty input; NULL with len > 0 is a
        // caller bug → fail-closed block JSON (heap-allocated; caller must free).
        let slice: &[u8] = if text.is_null() {
            if len != 0 {
                return to_c_string(&fail_closed_json("null input pointer"));
            }
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(text, len) }
        };

        // Parse caller-supplied options (NULL / empty / invalid JSON → defaults;
        // unknown category → fail-closed block).
        let opts = match unsafe { parse_opts(opts_json) } {
            Ok(opts) => opts,
            Err(e) => return to_c_string(&fail_closed_json(&e)),
        };

        // Run the detection pipeline (invalid UTF-8 → lossy scan + Block finding).
        let scan_result = ioguard_core::scan_bytes(slice, &opts);

        // Serialize to Contract-A JSON and hand ownership to the caller.
        match serde_json::to_string(&scan_result) {
            Ok(json) => to_c_string(&json),
            Err(_) => to_c_string(&fail_closed_json("serialization failed")),
        }
    });

    match result {
        Ok(ptr) => ptr,
        Err(_) => to_c_string(&fail_closed_json("internal error: scan panicked")),
    }
}

/// Free a JSON string previously returned by [`ioguard_scan`].
///
/// # Safety
/// - `json` must be NULL or a pointer previously returned by [`ioguard_scan`].
/// - Each non-NULL pointer must be freed exactly once.
#[no_mangle]
pub unsafe extern "C" fn ioguard_free(json: *mut c_char) {
    if !json.is_null() {
        drop(unsafe { CString::from_raw(json) });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caught_panic_returns_fail_closed_block_json() {
        let text = b"some text";
        let magic = CString::new("__test_panic").unwrap();
        let ptr = unsafe { ioguard_scan(text.as_ptr(), text.len(), magic.as_ptr()) };
        assert!(!ptr.is_null(), "a caught panic must return block JSON");
        let json = unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned();
        unsafe { ioguard_free(ptr) };
        let v: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
        assert_eq!(v["verdict"], "block");
        assert!(v.get("error").is_some(), "must have error field");
    }
}
