use std::{
    env,
    path::{Path, PathBuf},
};

fn main() {
    // Both the isolated experiment and the production crate compile the same
    // boundary against the exact bundled libduckdb-sys header.
    // Cargo executes the build script with the package root as its working
    // directory. Select only repository-owned literal source paths.
    let local = Path::new("src/native_boundary.cpp");
    let source = if local.is_file() {
        local
    } else {
        Path::new("../../crates/mcp-toolkit-scratchpad/src/native_boundary.cpp")
    };
    let include =
        PathBuf::from(env::var_os("DEP_DUCKDB_INCLUDE").expect("bundled DuckDB include directory"));
    println!("cargo:rerun-if-changed={}", source.display());
    println!(
        "cargo:rerun-if-changed={}",
        include.join("duckdb.h").display()
    );
    let mut build = cc::Build::new();
    build
        .cpp(true)
        .file(source)
        .include(include)
        .define("DUCKDB_STATIC_BUILD", None)
        .flag_if_supported("-std=c++11");
    // Match libduckdb-sys's bundled cc build profile when including its
    // exact internal vector declaration. No layout is redeclared here.
    if !matches!(env::var("DEBUG").as_deref(), Ok(v) if v != "false" && v != "0") {
        build.define("NDEBUG", None);
    }
    if build.get_compiler().is_like_msvc() {
        build.flag("/EHsc");
    } else {
        build.flag("-fexceptions");
    }
    build.compile("sedna_duckdb_boundary");
}
