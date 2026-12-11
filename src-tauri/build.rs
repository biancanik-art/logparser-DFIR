fn main() {
    println!("cargo:rerun-if-changed=../frontend/index.html");
    println!("cargo:rerun-if-changed=../frontend/app.js");
    println!("cargo:rerun-if-changed=../frontend/style.css");
    println!("cargo:rerun-if-changed=../.git/HEAD");
    let git_commit = std::process::Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    println!("cargo:rustc-env=LOGPARSER_GIT_COMMIT={git_commit}");
    tauri_build::build();
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        if let Ok(out_dir) = std::env::var("OUT_DIR") {
            let out_path = std::path::Path::new(&out_dir);
            println!("cargo:rustc-link-search=native={out_dir}");
            // tauri_build emits `rustc-link-arg-bins` for the compiled Windows resource
            // object/res file (`libresource.a` on GNU, `resource.lib` on MSVC), but leaves
            // integration tests without the Common-Controls v6.0 manifest needed by
            // `TaskDialogIndirect` in `comctl32.dll`.
            for candidate in ["libresource.a", "resource.lib"] {
                let res_lib = out_path.join(candidate);
                if res_lib.exists() {
                    println!("cargo:rustc-link-arg-tests={}", res_lib.display());
                    break;
                }
            }
        }
    }
}
