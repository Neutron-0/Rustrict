use rustrict::gateway::admin::{
    load_protected_credentials, router_credentials_path, save_protected_credentials,
    RouterCredentials,
};

#[test]
fn test_router_credentials_dpapi_save_and_load_roundtrip() {
    let temp_dir = std::env::temp_dir().join(format!("rustrict_test_creds_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&temp_dir);
    let cred_path = temp_dir.join("test_router.dpapi");

    let creds = RouterCredentials::new("admin_operator", "P@ssw0rd_Super_Secure_123!");

    // 1. Save credentials with DPAPI encryption and atomic write
    save_protected_credentials(&cred_path, &creds).expect("Save protected credentials");
    assert!(cred_path.exists(), "Protected credential file must exist");

    // 2. Load and decrypt credentials
    let loaded = load_protected_credentials(&cred_path).expect("Load protected credentials");
    assert_eq!(loaded.username, "admin_operator");
    assert_eq!(loaded.password.expose(), "P@ssw0rd_Super_Secure_123!");

    // Clean up
    let _ = std::fs::remove_file(&cred_path);
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_router_credentials_path_sanitization() {
    let path = router_credentials_path("openwrt/http:80", "192.168.1.1:8080");
    let filename = path.file_name().unwrap().to_str().unwrap();
    assert!(
        filename.contains("openwrthttp80"),
        "Provider must be sanitized of special characters"
    );
    assert!(
        filename.contains("192.168.1.18080"),
        "Target must be sanitized of colons"
    );
    assert!(filename.ends_with(".dpapi"));
}
