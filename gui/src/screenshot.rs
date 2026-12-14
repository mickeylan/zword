// theme-lint: 0
//! Saving a window screenshot as PNG (used by `--screenshot`).

use std::path::Path;

pub fn save_png(path: &Path, image: &egui::ColorImage) -> Result<(), String> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let file = std::fs::File::create(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let [width, height] = image.resolution();
    let mut encoder = png::Encoder::new(std::io::BufWriter::new(file), width as u32, height as u32);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().map_err(|e| e.to_string())?;
    let bytes: Vec<u8> = image.pixels().iter().flat_map(|p| p.to_array()).collect();
    writer.write_image_data(&bytes).map_err(|e| e.to_string())
}

pub(crate) fn save_and_close(ctx: &egui::Context, path: std::path::PathBuf) {
    let ctx2 = ctx.clone();
    ctx.request_screenshot(move |image| {
        if let Err(e) = save_png(&path, &image) {
            eprintln!("screenshot: {e}");
        } else {
            eprintln!("screenshot saved to {}", path.display());
        }
        ctx2.send_viewport_cmd(egui::ViewportCommand::Close);
    });
}
