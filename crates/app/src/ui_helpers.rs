use eframe::egui;

pub fn clean_display_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|&c| {
            !matches!(
                c as u32,
                0x0300..=0x036F
                    | 0x1AB0..=0x1AFF
                    | 0x1DC0..=0x1DFF
                    | 0x20D0..=0x20FF
                    | 0xFE20..=0xFE2F
            )
        })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "Telegram User".to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn render_qr_code(ui: &mut egui::Ui, data: &str) {
    let Ok(code) = qrcode::QrCode::new(data.as_bytes()) else {
        ui.label("Failed to render QR code.");
        return;
    };
    let width = code.width();
    let quiet = 2usize;
    let total_modules = width + quiet * 2;
    let module_px = 5.0f32;
    let side = total_modules as f32 * module_px;

    let (rect, _resp) = ui.allocate_exact_size(egui::vec2(side, side), egui::Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, 6.0, egui::Color32::WHITE);

    for y in 0..width {
        for x in 0..width {
            if code[(x, y)] == qrcode::Color::Dark {
                let min = rect.min
                    + egui::vec2((x + quiet) as f32 * module_px, (y + quiet) as f32 * module_px);
                let cell = egui::Rect::from_min_size(min, egui::vec2(module_px, module_px));
                painter.rect_filled(cell, 0.0, egui::Color32::BLACK);
            }
        }
    }
}

pub fn category_color(cat: &str) -> egui::Color32 {
    match cat {
        "Videos" => egui::Color32::from_rgb(231, 76, 60),
        "Photos" => egui::Color32::from_rgb(42, 171, 238),
        "Documents" => egui::Color32::from_rgb(46, 204, 113),
        "Music" => egui::Color32::from_rgb(155, 89, 182),
        "Archives" => egui::Color32::from_rgb(241, 196, 15),
        "Programs" => egui::Color32::from_rgb(230, 126, 34),
        _ => egui::Color32::from_gray(160),
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit + 1 < UNITS.len() {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{size:.2} {}", UNITS[unit])
    }
}
