use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/opendive.rc");
    println!("cargo:rerun-if-changed=assets/opendive.ico");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let res_obj = out_dir.join("opendive_res.o");
    let rc_path = PathBuf::from("assets/opendive.rc");
    if !rc_path.exists() {
        return;
    }

    let compiled = Command::new("windres")
        .args(["-O", "coff", "-i"])
        .arg(&rc_path)
        .arg("-o")
        .arg(&res_obj)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    if compiled && res_obj.exists() {
        println!("cargo:rustc-link-arg-bins={}", res_obj.display());
    } else {
        println!("cargo:warning=windres could not compile assets/opendive.rc; building without embedded icon");
    }
}
