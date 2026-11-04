//! Generate the C header with cbindgen into OUT_DIR (never into the source
//! tree). The committed copy at include/ioguard.h is kept for C consumers and
//! guarded by tests/header.rs, which fails when it drifts; refresh it with
//! `just header`.
fn main() {
    let crate_dir = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR");
    let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR");
    let output_file = std::path::Path::new(&out_dir).join("ioguard.h");

    let config =
        cbindgen::Config::from_file(std::path::Path::new(&crate_dir).join("cbindgen.toml"))
            .expect("failed to read cbindgen.toml");

    cbindgen::Builder::new()
        .with_crate(&crate_dir)
        .with_config(config)
        .generate()
        .expect("cbindgen failed to generate bindings")
        .write_to_file(&output_file);

    println!(
        "cargo:rustc-env=IOGUARD_GENERATED_HEADER={}",
        output_file.display()
    );
    println!("cargo:rerun-if-changed=src/lib.rs");
    println!("cargo:rerun-if-changed=cbindgen.toml");
}
