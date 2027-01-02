//! Unggah logo perusahaan dan ikon PWA/favicon turunannya (routes_users.py:
//! upload_logo, branding_icons.py). Penolakan dijawab Python.

use crate::{
    admin::{self, Me, Note, Reply},
    config::Config,
};
use image::{
    codecs::ico::{IcoEncoder, IcoFrame},
    imageops::{self, FilterType},
    ImageFormat, ImageReader, Limits, Rgba, RgbaImage,
};
use rusqlite::{params, Connection, Result as Sql};
use serde_json::json;
use std::{io::Cursor, path::Path};

const MAX_SIZE: usize = 2 * 1024 * 1024;
/// (berkas, ukuran piksel, padding dalam persen)
const ICONS: [(&str, u32, u32); 6] = [
    ("icon-192.png", 192, 8),
    ("icon-512.png", 512, 8),
    ("maskable-192.png", 192, 20),
    ("maskable-512.png", 512, 20),
    ("apple-touch-icon.png", 180, 10),
    ("favicon-32.png", 32, 4),
];

fn valid(extension: &str, data: &[u8]) -> bool {
    match extension {
        "png" => data.starts_with(b"\x89PNG\r\n\x1a\n"),
        "jpg" | "jpeg" => data.starts_with(b"\xff\xd8\xff"),
        "gif" => data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a"),
        "webp" => data.get(..4) == Some(b"RIFF") && data.get(8..12) == Some(b"WEBP"),
        _ => false,
    }
}

fn decode(data: &[u8]) -> Option<RgbaImage> {
    let mut reader = ImageReader::new(Cursor::new(data))
        .with_guessed_format()
        .ok()?;
    let allowed = [
        ImageFormat::Png,
        ImageFormat::Jpeg,
        ImageFormat::WebP,
        ImageFormat::Gif,
    ];
    if !reader.format().is_some_and(|f| allowed.contains(&f)) {
        return None;
    }
    let mut limits = Limits::default();
    limits.max_image_width = Some(8000);
    limits.max_image_height = Some(8000);
    reader.limits(limits);
    Some(reader.decode().ok()?.to_rgba8())
}

/// Logo dimuat utuh dan di tengah kanvas putih (tidak pernah diperbesar).
fn render(logo: &RgbaImage, size: u32, padding: u32) -> RgbaImage {
    let pad = (f64::from(size * padding) / 100.0).round() as u32;
    let inner = size.saturating_sub(pad * 2).max(1);
    let (width, height) = logo.dimensions();
    let fitted = if width > inner || height > inner {
        let scale = f64::from(inner) / f64::from(width.max(height));
        let side = |v: u32| ((f64::from(v) * scale).round() as u32).max(1);
        imageops::resize(logo, side(width), side(height), FilterType::Lanczos3)
    } else {
        logo.clone()
    };
    let mut canvas = RgbaImage::from_pixel(size, size, Rgba([255, 255, 255, 255]));
    let offset = |v: u32| i64::from((size - v) / 2);
    imageops::overlay(
        &mut canvas,
        &fitted,
        offset(fitted.width()),
        offset(fitted.height()),
    );
    canvas
}

fn rgb(image: RgbaImage) -> image::RgbImage {
    image::DynamicImage::ImageRgba8(image).to_rgb8()
}

fn icons(logo: &RgbaImage, folder: &Path) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(folder)?;
    for (name, size, padding) in ICONS {
        rgb(render(logo, size, padding)).save(folder.join(name))?;
    }
    let base = render(logo, 48, 0);
    let frames = [16, 32, 48]
        .into_iter()
        .map(|side| {
            let small = imageops::resize(&base, side, side, FilterType::Lanczos3);
            IcoFrame::as_png(&small, side, side, image::ExtendedColorType::Rgba8)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let out = std::fs::File::create(folder.join("favicon.ico"))?;
    IcoEncoder::new(out).encode_images(&frames)?;
    Ok(())
}

pub fn upload(
    conn: &Connection,
    cfg: &Config,
    me: &Me,
    file: Option<(String, Vec<u8>)>,
) -> Sql<Option<Reply>> {
    if !me.super_admin {
        return Ok(None);
    }
    let Some((name, data)) = file else {
        return Ok(None);
    };
    let extension = name
        .rsplit_once('.')
        .map(|(_, e)| e.to_lowercase())
        .unwrap_or_default();
    if data.is_empty() || data.len() > MAX_SIZE || !valid(&extension, &data) {
        return Ok(None);
    }
    let folder = cfg.assets.join("uploads");
    if std::fs::create_dir_all(&folder).is_err() {
        return Ok(None);
    }
    crate::files::clear_logo(&folder);
    let filename = format!("company-logo.{extension}");
    if std::fs::write(folder.join(&filename), &data).is_err() {
        return Ok(None);
    }
    // Ikon turunan boleh gagal; logonya tetap tersimpan.
    match decode(&data) {
        Some(logo) => {
            if let Err(e) = icons(&logo, &folder.join("pwa")) {
                eprintln!("ikon logo: {e}");
            }
        }
        None => eprintln!("ikon logo: gambar tidak bisa dibaca"),
    }
    let now = time::OffsetDateTime::now_utc();
    let url = format!("/static/uploads/{filename}?v={}", now.unix_timestamp());
    let stamp = crate::db::timestamps(now).0;
    let changed = conn.execute(
        "UPDATE system_config SET value = ?1, updated_at = ?2 WHERE key = 'nms_logo_url'",
        params![url, stamp],
    )?;
    if changed == 0 {
        conn.execute(
            "INSERT INTO system_config (key, value, updated_at) VALUES ('nms_logo_url', ?1, ?2)",
            params![url, stamp],
        )?;
    }
    Ok(admin::saved(
        json!({"success": true, "logo_url": url}),
        Note {
            action: "logo_upload",
            category: "general",
            target: "branding".into(),
            detail: format!("Uploaded company logo ({extension}, {} bytes)", data.len()),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn centered_without_upscaling() {
        let logo = RgbaImage::from_pixel(10, 4, Rgba([0, 0, 0, 255]));
        let out = render(&logo, 32, 4);
        assert_eq!(out.dimensions(), (32, 32));
        assert_eq!(out.get_pixel(16, 16), &Rgba([0, 0, 0, 255]));
        assert_eq!(out.get_pixel(5, 16), &Rgba([255, 255, 255, 255]));
    }
}
