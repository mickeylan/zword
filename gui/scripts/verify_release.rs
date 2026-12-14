/// The ordinary executable mentions the QA environment variable to warn
/// that it has no effect. Only the input hook carries this marker.
pub fn check(bytes: &[u8]) -> Result<(), &'static str> {
    let marker = b"ZWORD_DESKTOP_SCRIPTED_INPUT_ENABLED";
    if bytes.windows(marker.len()).any(|w| w == marker) {
        return Err("Refusing to package a GUI with scripted input enabled.");
    }
    Ok(())
}
