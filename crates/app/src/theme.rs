use eframe::egui::{self, Color32, CornerRadius, FontId, Margin, Sense, Stroke, Vec2};

/// Semantic color tokens derived from `design-system/tele2drive-rs/MASTER.md`
/// (UI/UX Pro Max: Flat Swiss Minimalism — Folder Blue + File Amber).
#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub bg: Color32,
    pub sidebar: Color32,
    pub card: Color32,
    pub muted: Color32,
    pub hover: Color32,
    pub border: Color32,
    pub fg: Color32,
    pub fg_muted: Color32,
    pub primary: Color32,
    pub primary_hover: Color32,
    pub on_primary: Color32,
    pub accent_amber: Color32,
    pub success: Color32,
    pub warning: Color32,
    pub danger: Color32,
}

impl Palette {
    pub fn dark() -> Self {
        Self {
            bg: Color32::from_rgb(11, 17, 32),            // #0B1120
            sidebar: Color32::from_rgb(15, 23, 42),       // #0F172A
            card: Color32::from_rgb(22, 32, 51),          // #162033
            muted: Color32::from_rgb(30, 41, 59),         // #1E293B
            hover: Color32::from_rgb(38, 52, 74),         // #26344A
            border: Color32::from_rgb(39, 53, 77),        // #27354D
            fg: Color32::from_rgb(248, 250, 252),         // #F8FAFC
            fg_muted: Color32::from_rgb(148, 163, 184),   // #94A3B8
            primary: Color32::from_rgb(37, 99, 235),      // #2563EB
            primary_hover: Color32::from_rgb(59, 130, 246), // #3B82F6
            on_primary: Color32::WHITE,
            accent_amber: Color32::from_rgb(245, 158, 11), // #F59E0B
            success: Color32::from_rgb(34, 197, 94),      // #22C55E
            warning: Color32::from_rgb(245, 158, 11),     // #F59E0B
            danger: Color32::from_rgb(239, 68, 68),       // #EF4444
        }
    }

    pub fn light() -> Self {
        Self {
            bg: Color32::from_rgb(248, 250, 252),         // #F8FAFC
            sidebar: Color32::from_rgb(241, 245, 253),    // #F1F5FD
            card: Color32::WHITE,                         // #FFFFFF
            muted: Color32::from_rgb(241, 245, 249),      // #F1F5F9
            hover: Color32::from_rgb(226, 232, 240),      // #E2E8F0
            border: Color32::from_rgb(226, 232, 240),     // #E2E8F0
            fg: Color32::from_rgb(15, 23, 42),            // #0F172A
            fg_muted: Color32::from_rgb(71, 85, 105),     // #475569
            primary: Color32::from_rgb(37, 99, 235),      // #2563EB
            primary_hover: Color32::from_rgb(29, 78, 216), // #1D4ED8
            on_primary: Color32::WHITE,
            accent_amber: Color32::from_rgb(217, 119, 6), // #D97706
            success: Color32::from_rgb(22, 163, 74),      // #16A34A
            warning: Color32::from_rgb(217, 119, 6),      // #D97706
            danger: Color32::from_rgb(220, 38, 38),       // #DC2626
        }
    }

    pub fn for_mode(dark_mode: bool) -> Self {
        if dark_mode {
            Self::dark()
        } else {
            Self::light()
        }
    }
}

/// Load native Windows Segoe UI font for crisp desktop typography.
pub fn configure_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    if let Ok(segoe) = std::fs::read(r"C:\Windows\Fonts\segoeui.ttf") {
        fonts.font_data.insert(
            "segoe_ui".to_owned(),
            egui::FontData::from_owned(segoe).into(),
        );
        if let Some(prop) = fonts.families.get_mut(&egui::FontFamily::Proportional) {
            prop.insert(0, "segoe_ui".to_owned());
        }
    }
    ctx.set_fonts(fonts);
}

/// Apply the full UI/UX Pro Max visual tokens, spacing, and radii to `egui::Context`.
pub fn apply_theme(ctx: &egui::Context, dark_mode: bool) -> Palette {
    let p = Palette::for_mode(dark_mode);
    let mut visuals = if dark_mode {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };

    visuals.panel_fill = p.bg;
    visuals.window_fill = p.card;
    visuals.extreme_bg_color = p.sidebar;
    visuals.faint_bg_color = p.muted;
    visuals.override_text_color = Some(p.fg);
    visuals.hyperlink_color = p.primary;

    visuals.selection.bg_fill = p.primary;
    visuals.selection.stroke = Stroke::new(1.0_f32, p.on_primary);

    visuals.widgets.noninteractive.bg_fill = p.card;
    visuals.widgets.noninteractive.weak_bg_fill = p.muted;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.border);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.fg);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(8);

    visuals.widgets.inactive.bg_fill = p.muted;
    visuals.widgets.inactive.weak_bg_fill = p.muted;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.border);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, p.fg);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(7);

    visuals.widgets.hovered.bg_fill = p.hover;
    visuals.widgets.hovered.weak_bg_fill = p.hover;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, p.primary);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, p.fg);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(7);

    visuals.widgets.active.bg_fill = p.primary;
    visuals.widgets.active.weak_bg_fill = p.primary;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, p.primary);
    visuals.widgets.active.fg_stroke = Stroke::new(1.5_f32, p.on_primary);
    visuals.widgets.active.corner_radius = CornerRadius::same(7);

    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = Vec2::new(10.0, 8.0);
    style.spacing.button_padding = Vec2::new(12.0, 6.0);
    style.spacing.interact_size.y = 30.0;
    style.spacing.window_margin = Margin::same(16);
    style.text_styles.insert(
        egui::TextStyle::Heading,
        FontId::proportional(20.0),
    );
    style.text_styles.insert(
        egui::TextStyle::Body,
        FontId::proportional(14.0),
    );
    style.text_styles.insert(
        egui::TextStyle::Button,
        FontId::proportional(13.5),
    );
    style.text_styles.insert(
        egui::TextStyle::Small,
        FontId::proportional(12.0),
    );
    ctx.set_style(style);

    p
}

pub fn card_frame(p: Palette) -> egui::Frame {
    egui::Frame::new()
        .fill(p.card)
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(14, 12))
}

pub fn primary_button(ui: &mut egui::Ui, p: Palette, text: &str) -> egui::Response {
    let btn = egui::Button::new(
        egui::RichText::new(text)
            .color(p.on_primary)
            .strong(),
    )
    .fill(p.primary)
    .stroke(Stroke::NONE)
    .corner_radius(CornerRadius::same(7));
    ui.add(btn).on_hover_cursor(egui::CursorIcon::PointingHand)
}

pub fn danger_button(ui: &mut egui::Ui, p: Palette, text: &str) -> egui::Response {
    let btn = egui::Button::new(egui::RichText::new(text).color(p.danger).strong())
        .fill(Color32::TRANSPARENT)
        .stroke(Stroke::new(1.0_f32, p.danger))
        .corner_radius(CornerRadius::same(7));
    ui.add(btn).on_hover_cursor(egui::CursorIcon::PointingHand)
}

pub fn kpi_card(ui: &mut egui::Ui, p: Palette, label: &str, value: &str, accent: Color32) {
    let frame = egui::Frame::new()
        .fill(p.card)
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(14, 12));

    frame.show(ui, |ui| {
        ui.set_min_width(120.0);
        ui.vertical(|ui| {
            // Subtle colored top indicator bar
            let (bar_rect, _) = ui.allocate_exact_size(Vec2::new(28.0, 3.0), Sense::hover());
            ui.painter().rect_filled(bar_rect, 2.0, accent);
            ui.add_space(6.0);
            ui.label(
                egui::RichText::new(label.to_uppercase())
                    .size(11.0)
                    .color(p.fg_muted),
            );
            ui.add_space(2.0);
            ui.label(egui::RichText::new(value).size(22.0).strong().color(p.fg));
        });
    });
}

pub fn status_pill(ui: &mut egui::Ui, p: Palette, dot_color: Color32, text: &str) {
    let frame = egui::Frame::new()
        .fill(p.muted)
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(10, 4));
    frame.show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            let (dot_rect, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
            ui.painter()
                .circle_filled(dot_rect.center(), 4.0, dot_color);
            ui.label(egui::RichText::new(text).size(12.0).color(p.fg));
        });
    });
}

#[derive(Debug, Clone, Copy)]
pub enum NavIcon {
    Drive,
    Folder,
    Watch,
    Transfer,
    Account,
    Shield,
}

/// Full-width modern sidebar navigation button with crisp geometric vector icon (zero emojis).
pub fn nav_button(
    ui: &mut egui::Ui,
    p: Palette,
    selected: bool,
    icon: NavIcon,
    label: &str,
) -> egui::Response {
    let width = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 36.0), Sense::click());
    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);

    let bg = if selected {
        p.primary.linear_multiply(0.18)
    } else if resp.hovered() {
        p.hover
    } else {
        Color32::TRANSPARENT
    };
    let fg = if selected { p.primary_hover } else { p.fg };

    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(8), bg);

    if selected {
        let bar = egui::Rect::from_min_size(
            egui::pos2(rect.min.x + 2.0, rect.min.y + 8.0),
            Vec2::new(3.0, rect.height() - 16.0),
        );
        painter.rect_filled(bar, 2.0, p.primary);
    }

    // Draw crisp geometric 14x14 vector icon
    let icon_center = egui::pos2(rect.min.x + 22.0, rect.center().y);
    draw_nav_icon(painter, icon_center, icon, fg);

    painter.text(
        egui::pos2(rect.min.x + 38.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        label,
        FontId::proportional(13.5),
        fg,
    );

    resp
}

fn draw_nav_icon(painter: &egui::Painter, c: egui::Pos2, icon: NavIcon, color: Color32) {
    let s = Stroke::new(1.5_f32, color);
    match icon {
        NavIcon::Drive => {
            let r = egui::Rect::from_center_size(c, Vec2::new(14.0, 10.0));
            painter.rect_stroke(r, 2.0, s, egui::StrokeKind::Inside);
            painter.circle_filled(egui::pos2(r.max.x - 3.5, r.center().y), 1.3, color);
        }
        NavIcon::Folder => {
            let r = egui::Rect::from_center_size(c + Vec2::new(0.0, 1.0), Vec2::new(14.0, 10.0));
            painter.rect_stroke(r, 2.0, s, egui::StrokeKind::Inside);
            let tab = egui::Rect::from_min_size(
                egui::pos2(r.min.x, r.min.y - 2.5),
                Vec2::new(6.0, 3.0),
            );
            painter.rect_filled(tab, 1.0, color);
        }
        NavIcon::Watch => {
            painter.circle_stroke(c, 6.0, s);
            painter.line_segment([c, c + Vec2::new(0.0, -3.5)], s);
            painter.line_segment([c, c + Vec2::new(3.0, 1.5)], s);
        }
        NavIcon::Transfer => {
            painter.line_segment([c + Vec2::new(-3.0, 4.0), c + Vec2::new(-3.0, -4.0)], s);
            painter.line_segment([c + Vec2::new(3.0, -4.0), c + Vec2::new(3.0, 4.0)], s);
            painter.circle_filled(c + Vec2::new(-3.0, -4.0), 1.5, color);
            painter.circle_filled(c + Vec2::new(3.0, 4.0), 1.5, color);
        }
        NavIcon::Account => {
            painter.circle_stroke(c + Vec2::new(0.0, -2.5), 3.0, s);
            let body = egui::Rect::from_center_size(c + Vec2::new(0.0, 4.5), Vec2::new(11.0, 5.0));
            painter.rect_stroke(body, 2.5, s, egui::StrokeKind::Inside);
        }
        NavIcon::Shield => {
            let pts = vec![
                c + Vec2::new(0.0, -6.5),
                c + Vec2::new(5.5, -3.5),
                c + Vec2::new(4.5, 2.5),
                c + Vec2::new(0.0, 6.5),
                c + Vec2::new(-4.5, 2.5),
                c + Vec2::new(-5.5, -3.5),
            ];
            painter.add(egui::Shape::closed_line(pts, s));
        }
    }
}

/// Dismissible alert banner with left color stripe.
pub fn status_banner(ui: &mut egui::Ui, p: Palette, is_ok: bool, msg: &str) -> bool {
    let accent = if is_ok { p.success } else { p.danger };
    let mut dismissed = false;
    let frame = egui::Frame::new()
        .fill(p.card)
        .stroke(Stroke::new(1.0_f32, accent.linear_multiply(0.6)))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(12, 8));

    frame.show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal(|ui| {
            let (dot, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
            ui.painter().circle_filled(dot.center(), 4.0, accent);
            ui.label(egui::RichText::new(msg).color(p.fg));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .small_button("×")
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .clicked()
                {
                    dismissed = true;
                }
            });
        });
    });
    dismissed
}

/// Custom frameless window titlebar (drag to move, double-click maximize, custom min/max/close).
pub fn render_custom_titlebar(
    ctx: &egui::Context,
    p: Palette,
    status_subtitle: &str,
    brand_icon: Option<&egui::TextureHandle>,
) {
    let is_maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));

    let bar_frame = egui::Frame::new()
        .fill(p.sidebar)
        .stroke(Stroke::new(1.0_f32, p.border))
        .inner_margin(Margin::symmetric(12, 0));

    egui::TopBottomPanel::top("custom_titlebar")
        .exact_height(38.0)
        .frame(bar_frame)
        .show(ctx, |ui| {
            let full_rect = ui.max_rect();
            let controls_width = 114.0;
            let drag_rect = egui::Rect::from_min_max(
                full_rect.min,
                egui::pos2((full_rect.max.x - controls_width).max(full_rect.min.x), full_rect.max.y),
            );
            let drag_resp = ui.interact(
                drag_rect,
                egui::Id::new("titlebar_drag_area"),
                Sense::click_and_drag(),
            );
            if drag_resp.drag_started_by(egui::PointerButton::Primary) {
                ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
            }
            if drag_resp.double_clicked() {
                ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!is_maximized));
            }

            ui.horizontal_centered(|ui| {
                // Brand icon + title
                if let Some(tex) = brand_icon {
                    ui.add(egui::Image::new(tex).fit_to_exact_size(Vec2::splat(20.0)));
                } else {
                    let (emblem, _) = ui.allocate_exact_size(Vec2::splat(20.0), Sense::hover());
                    ui.painter().rect_filled(emblem, 5.0, p.primary);
                    ui.painter().text(
                        emblem.center(),
                        egui::Align2::CENTER_CENTER,
                        "G",
                        FontId::proportional(12.0),
                        p.on_primary,
                    );
                }
                ui.add_space(3.0);
                ui.label(egui::RichText::new("GramDrive").size(13.0).strong().color(p.fg));
                ui.label(
                    egui::RichText::new(format!("· {status_subtitle}"))
                        .size(11.5)
                        .color(p.fg_muted),
                );

                // Right-aligned custom window control buttons
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 2.0;

                    // Close (hide to tray)
                    if window_ctrl_btn(ui, p, WindowCtrl::Close).clicked() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                    }
                    // Maximize / Restore
                    if window_ctrl_btn(ui, p, WindowCtrl::Maximize(is_maximized)).clicked() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!is_maximized));
                    }
                    // Minimize
                    if window_ctrl_btn(ui, p, WindowCtrl::Minimize).clicked() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                    }
                });
            });
        });

    // Edge resize handles when not maximized
    if !is_maximized {
        handle_frameless_resize(ctx);
    }

    // Crisp 1px outer window border overlay
    let screen_rect = ctx.screen_rect();
    ctx.layer_painter(egui::LayerId::new(
        egui::Order::Foreground,
        egui::Id::new("frameless_outer_border"),
    ))
    .rect_stroke(
        screen_rect,
        CornerRadius::ZERO,
        Stroke::new(1.0_f32, p.border),
        egui::StrokeKind::Inside,
    );
}

enum WindowCtrl {
    Minimize,
    Maximize(bool),
    Close,
}

fn window_ctrl_btn(ui: &mut egui::Ui, p: Palette, kind: WindowCtrl) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(34.0, 26.0), Sense::click());
    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    let is_close = matches!(kind, WindowCtrl::Close);

    let bg = if resp.hovered() {
        if is_close { p.danger } else { p.hover }
    } else {
        Color32::TRANSPARENT
    };
    let fg = if resp.hovered() && is_close {
        Color32::WHITE
    } else {
        p.fg
    };

    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(6), bg);
    let c = rect.center();
    let s = Stroke::new(1.3_f32, fg);

    match kind {
        WindowCtrl::Minimize => {
            painter.line_segment([c + Vec2::new(-5.0, 0.0), c + Vec2::new(5.0, 0.0)], s);
        }
        WindowCtrl::Maximize(false) => {
            let r = egui::Rect::from_center_size(c, Vec2::splat(9.0));
            painter.rect_stroke(r, 1.5, s, egui::StrokeKind::Inside);
        }
        WindowCtrl::Maximize(true) => {
            let r1 = egui::Rect::from_center_size(c + Vec2::new(-1.0, 1.0), Vec2::splat(7.5));
            let r2 = egui::Rect::from_center_size(c + Vec2::new(1.5, -1.5), Vec2::splat(7.5));
            painter.rect_stroke(r2, 1.0, s, egui::StrokeKind::Inside);
            painter.rect_filled(r1, 1.0, if resp.hovered() { bg } else { p.sidebar });
            painter.rect_stroke(r1, 1.0, s, egui::StrokeKind::Inside);
        }
        WindowCtrl::Close => {
            painter.line_segment([c + Vec2::new(-4.5, -4.5), c + Vec2::new(4.5, 4.5)], s);
            painter.line_segment([c + Vec2::new(4.5, -4.5), c + Vec2::new(-4.5, 4.5)], s);
        }
    }

    resp
}

fn handle_frameless_resize(ctx: &egui::Context) {
    let Some(pos) = ctx.input(|i| i.pointer.hover_pos()) else {
        return;
    };
    let rect = ctx.screen_rect();
    let margin = 6.0;

    let left = pos.x <= rect.min.x + margin;
    let right = pos.x >= rect.max.x - margin;
    let top = pos.y <= rect.min.y + margin;
    let bottom = pos.y >= rect.max.y - margin;

    let dir = match (left, right, top, bottom) {
        (true, false, true, false) => Some((egui::ResizeDirection::NorthWest, egui::CursorIcon::ResizeNwSe)),
        (false, true, true, false) => Some((egui::ResizeDirection::NorthEast, egui::CursorIcon::ResizeNeSw)),
        (true, false, false, true) => Some((egui::ResizeDirection::SouthWest, egui::CursorIcon::ResizeNeSw)),
        (false, true, false, true) => Some((egui::ResizeDirection::SouthEast, egui::CursorIcon::ResizeNwSe)),
        (true, false, false, false) => Some((egui::ResizeDirection::West, egui::CursorIcon::ResizeHorizontal)),
        (false, true, false, false) => Some((egui::ResizeDirection::East, egui::CursorIcon::ResizeHorizontal)),
        (false, false, true, false) => Some((egui::ResizeDirection::North, egui::CursorIcon::ResizeVertical)),
        (false, false, false, true) => Some((egui::ResizeDirection::South, egui::CursorIcon::ResizeVertical)),
        _ => None,
    };

    if let Some((resize_dir, cursor)) = dir {
        ctx.set_cursor_icon(cursor);
        if ctx.input(|i| i.pointer.primary_pressed()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::BeginResize(resize_dir));
        }
    }
}
