use super::*;

#[test]
fn fatal_errors_are_recognised() {
    let fatal = error_response("FATAL", "57P01", "terminating");
    assert!(is_fatal(&fatal[5..]));
    let error = error_response("ERROR", "22012", "division by zero");
    assert!(!is_fatal(&error[5..]));
    // Localized S with a non-localized V.
    let mut p = b"SFATALE\0VFATAL\0C57P01\0Mx\0\0".to_vec();
    assert!(is_fatal(&p));
    p = b"SERREUR\0VERROR\0C22012\0Mx\0\0".to_vec();
    assert!(!is_fatal(&p));
}

#[test]
fn session_error_display_is_fixed_text() {
    let e = SessionError::Server("the server connection was lost");
    assert_eq!(
        e.to_string(),
        "server connection: the server connection was lost"
    );
}
