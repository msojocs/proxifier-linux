use std::sync::{Arc, OnceLock};

const ICON_SIZE: u32 = 128;
const ICON_SVG: &[u8] = include_bytes!("../../../packaging/desktop/proxifier-linux.svg");

/// Rasterizes the packaged application icon for native window and tray APIs.
///
/// Desktop environments resolve the `.desktop` icon through the icon theme, but
/// GPUI's X11 window icon and StatusNotifierItem pixmap are process-local values.
/// Keeping one embedded source gives all three surfaces the same artwork when the
/// icon theme cache is stale or unavailable.
pub fn application_icon() -> Option<Arc<image::RgbaImage>> {
    static ICON: OnceLock<Option<Arc<image::RgbaImage>>> = OnceLock::new();
    ICON.get_or_init(render_application_icon).clone()
}

fn render_application_icon() -> Option<Arc<image::RgbaImage>> {
    let tree = resvg::usvg::Tree::from_data(ICON_SVG, &resvg::usvg::Options::default()).ok()?;
    let source_size = tree.size();
    let scale = (ICON_SIZE as f32 / source_size.width())
        .min(ICON_SIZE as f32 / source_size.height());
    let offset_x = (ICON_SIZE as f32 - source_size.width() * scale) / 2.0;
    let offset_y = (ICON_SIZE as f32 - source_size.height() * scale) / 2.0;

    let mut pixmap = resvg::tiny_skia::Pixmap::new(ICON_SIZE, ICON_SIZE)?;
    let transform = resvg::tiny_skia::Transform::from_scale(scale, scale)
        .post_translate(offset_x, offset_y);
    {
        let mut target = pixmap.as_mut();
        resvg::render(&tree, transform, &mut target);
    }

    let mut pixels = Vec::with_capacity((ICON_SIZE * ICON_SIZE * 4) as usize);
    for pixel in pixmap.pixels() {
        if pixel.alpha() == 0 {
            pixels.extend_from_slice(&[0, 0, 0, 0]);
        } else {
            let pixel = pixel.demultiply();
            pixels.extend_from_slice(&[
                pixel.red(),
                pixel.green(),
                pixel.blue(),
                pixel.alpha(),
            ]);
        }
    }
    image::RgbaImage::from_raw(ICON_SIZE, ICON_SIZE, pixels).map(Arc::new)
}

#[cfg(test)]
mod tests {
    use super::{ICON_SIZE, application_icon};

    #[test]
    fn packaged_icon_is_rasterizable() {
        let icon = application_icon().expect("packaged SVG should rasterize");
        assert_eq!(icon.dimensions(), (ICON_SIZE, ICON_SIZE));
    }
}
