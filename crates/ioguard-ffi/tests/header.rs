//! The committed C header must match what cbindgen generates from src/lib.rs.
//! Refresh it with `just header` (IOGUARD_BLESS=1 rewrites the committed copy).

#[test]
fn committed_header_matches_generated() {
    let generated = std::fs::read_to_string(env!("IOGUARD_GENERATED_HEADER"))
        .expect("generated header in OUT_DIR");
    let committed_path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../include/ioguard.h");
    if std::env::var_os("IOGUARD_BLESS").is_some() {
        std::fs::write(&committed_path, &generated).expect("write include/ioguard.h");
        return;
    }
    let committed = std::fs::read_to_string(&committed_path).expect("include/ioguard.h");
    assert!(
        committed == generated,
        "include/ioguard.h is stale: run `just header` and commit the result"
    );
}
