fn main() {
    // The GitHub repo ("owner/name") the window checks for new releases. Set by
    // the GitHub Actions workflow and by installer\build.ps1 (from `git remote`).
    // Left unset, update checks are off in that build.
    println!("cargo:rerun-if-env-changed=REKIT_UPDATE_REPO");
    tauri_build::build()
}
