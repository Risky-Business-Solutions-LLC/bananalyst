//! Turns the core colour tokens into egui styling, and holds the fonts.

use bananalyst_core::theme::{Palette, Rgb};
use eframe::egui::{self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, Stroke, TextStyle};

// macOS modifier symbols come from the bundled Phosphor icon font: neither
// Atkinson Hyperlegible nor egui's own fonts have ⇧ (U+21E7) or ⌥ (U+2325),
// which rendered as empty boxes. Command (U+E1C4), Shift (U+E52E, "arrow fat
// up") and Option (U+E8A8) share one drawing style.

/// Platform-appropriate primary command modifier label (⌘ on macOS, `Ctrl+` elsewhere).
#[cfg(target_os = "macos")]
pub const CMD: &str = "\u{E1C4}";
#[cfg(not(target_os = "macos"))]
pub const CMD: &str = "Ctrl+";

/// Platform-appropriate option/alt modifier label.
#[cfg(target_os = "macos")]
pub const OPT: &str = "Option";
#[cfg(not(target_os = "macos"))]
pub const OPT: &str = "Alt";

/// Platform-appropriate Shift+Command prefix.
#[cfg(target_os = "macos")]
pub const SHIFT_CMD: &str = "\u{E52E}\u{E1C4}";
#[cfg(not(target_os = "macos"))]
pub const SHIFT_CMD: &str = "Ctrl+Shift+";

/// Quiet mode on or off. Not Shift-Cmd-Q: on macOS that is Log Out, one key
/// away from Quit, and Quiet mode is a safety switch.
#[cfg(target_os = "macos")]
pub const QUIET_SHORTCUT: &str = "\u{E8A8}\u{E1C4}Q";
#[cfg(not(target_os = "macos"))]
pub const QUIET_SHORTCUT: &str = "Ctrl+Alt+Q";

/// Platform-appropriate OS credential store display name.
#[cfg(target_os = "macos")]
pub const KEYRING_NAME: &str = "macOS Keychain";
#[cfg(target_os = "windows")]
pub const KEYRING_NAME: &str = "Windows Credential Manager";
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub const KEYRING_NAME: &str = "System Keyring";

pub fn cmd(key: &str) -> String {
    format!("{CMD}{key}")
}

pub fn shift_cmd(key: &str) -> String {
    format!("{SHIFT_CMD}{key}")
}

/// Platform-appropriate Option/Alt+Command prefix (⌥⌘ on macOS).
#[cfg(target_os = "macos")]
pub const OPT_CMD: &str = "\u{E8A8}\u{E1C4}";
#[cfg(not(target_os = "macos"))]
pub const OPT_CMD: &str = "Ctrl+Alt+";

pub fn opt_cmd(key: &str) -> String {
    format!("{OPT_CMD}{key}")
}

/// The Delete key: Phosphor's backspace glyph (U+E0AE) on macOS, where ⌫
/// (U+232B) has no glyph in the bundled fonts; the key's name elsewhere.
#[cfg(target_os = "macos")]
pub const DELETE_KEY: &str = "\u{E0AE}";
#[cfg(not(target_os = "macos"))]
pub const DELETE_KEY: &str = "Delete";

/// Show or hide the sidebar: ⌃⌘S on macOS (Control glyph U+ECA6 from
/// Phosphor), Ctrl+Shift+S elsewhere (Ctrl+Alt is already "Option-Command").
#[cfg(target_os = "macos")]
pub const SIDEBAR_SHORTCUT: &str = "\u{ECA6}\u{E1C4}S";
#[cfg(not(target_os = "macos"))]
pub const SIDEBAR_SHORTCUT: &str = "Ctrl+Shift+S";

/// Turn a key label written the macOS way ("Shift-⌘Z", "Opt-⌘I", "⌘N") into
/// this platform's form (⇧⌘Z / ⌥⌘I on macOS, Ctrl+Shift+Z / Ctrl+Alt+I elsewhere).
pub fn keys(label: &str) -> String {
    label
        .replace("Shift-\u{2318}", SHIFT_CMD)
        .replace("Opt-\u{2318}", OPT_CMD)
        .replace("\u{2318}", CMD)
}

/// A button for an action that cannot be undone: the first click asks,
/// inline, and only the second ("Remove Key", say) does it. Returns true then.
pub fn confirm_button(ui: &mut egui::Ui, p: &Palette, id: impl std::hash::Hash + std::fmt::Debug, label: &str, question: &str, confirm: &str) -> bool {
    let id = egui::Id::new(("confirm_button", id));
    let asking = ui.data(|d| d.get_temp::<bool>(id).unwrap_or(false));
    if !asking {
        if ui.button(label).clicked() {
            ui.data_mut(|d| d.insert_temp(id, true));
        }
        return false;
    }
    ui.label(egui::RichText::new(question).color(c(p.text)));
    let cancel = ui.button("Cancel").clicked();
    let yes = ui.button(egui::RichText::new(confirm).color(c(p.risk))).clicked();
    if cancel || yes {
        ui.data_mut(|d| d.remove::<bool>(id));
    }
    yes
}

pub fn c(rgb: Rgb) -> Color32 {
    Color32::from_rgb(rgb.0, rgb.1, rgb.2)
}

/// The closed type scale (docs/design/cross-platform-ui.md, phase 2). Every
/// font size in the app comes from here; there are no other literal sizes.
pub mod text {
    /// The wordmark on the welcome screen, and nowhere else.
    pub const DISPLAY: f32 = 28.0;
    /// Report headings.
    pub const TITLE: f32 = 20.0;
    /// View, panel and inspector headings (SemiBold).
    pub const HEADLINE: f32 = 17.0;
    pub const BODY: f32 = 14.0;
    /// Buttons, tabs, toolbar items.
    pub const CONTROL: f32 = 13.0;
    /// Item labels on the canvas, field labels.
    pub const LABEL: f32 = 13.0;
    /// Secondary text, link labels, dense monospace (logs, hashes).
    pub const FOOTNOTE: f32 = 12.0;
    /// The smallest running text: legends, counts, axis ticks.
    pub const CAPTION: f32 = 11.0;
    /// Tiny bold badges on canvas items ("AI"). Never running text.
    pub const BADGE: f32 = 10.0;
    /// Section labels in panels (SemiBold, sentence case, muted).
    pub const SECTION: f32 = 11.5;
    /// Values, addresses and keys.
    pub const MONO: f32 = 13.0;
}

/// Spacing (4-point grid), corner radii, strokes and elevation.
pub mod tokens {
    pub const SP1: f32 = 4.0;
    pub const SP2: f32 = 8.0;
    pub const SP3: f32 = 12.0;
    pub const SP4: f32 = 16.0;
    pub const SP6: f32 = 24.0;
    /// Gap between the window edge and content, and between regions.
    pub const GUTTER: i8 = 12;
    pub const CONTROL_HEIGHT: f32 = 28.0;

    pub const R_BADGE: u8 = 4;
    pub const R_CONTROL: u8 = 6;
    /// Cards, menus, popovers.
    pub const R_CARD: u8 = 10;
    pub const R_DIALOG: u8 = 12;

    /// Borders, separators, controls.
    pub const STROKE_HAIRLINE: f32 = 1.0;
    /// Item outlines on the canvas (solid when confirmed, dashed when unreviewed).
    pub const STROKE_ITEM: f32 = 1.5;
    /// Risk halo, Find ring, the yellow part of the selection ring.
    pub const STROKE_EMPHASIS: f32 = 2.0;
}

const F_REGULAR: &str = "ahn-regular";
const F_MEDIUM: &str = "ahn-medium";
const F_SEMIBOLD: &str = "ahn-semibold";
const F_BOLD: &str = "ahn-bold";
const F_ITALIC: &str = "ahn-italic";
const F_MONO: &str = "ahm-regular";

/// Atkinson Hyperlegible Next (proportional, five styles) and Atkinson
/// Hyperlegible Mono, both SIL OFL 1.1 (assets/fonts/OFL.txt). Phosphor icons
/// are a fallback in every family so icons work in any weight.
pub fn install_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let files: [(&str, &'static [u8]); 6] = [
        (F_REGULAR, include_bytes!("../assets/fonts/AtkinsonHyperlegibleNext-Regular.ttf")),
        (F_MEDIUM, include_bytes!("../assets/fonts/AtkinsonHyperlegibleNext-Medium.ttf")),
        (F_SEMIBOLD, include_bytes!("../assets/fonts/AtkinsonHyperlegibleNext-SemiBold.ttf")),
        (F_BOLD, include_bytes!("../assets/fonts/AtkinsonHyperlegibleNext-Bold.ttf")),
        (F_ITALIC, include_bytes!("../assets/fonts/AtkinsonHyperlegibleNext-Italic.ttf")),
        (F_MONO, include_bytes!("../assets/fonts/AtkinsonHyperlegibleMono-Regular.ttf")),
    ];
    for (name, bytes) in files {
        fonts.font_data.insert(name.into(), FontData::from_static(bytes).into());
    }
    fonts.families.entry(FontFamily::Proportional).or_default().insert(0, F_REGULAR.into());
    fonts.families.entry(FontFamily::Monospace).or_default().insert(0, F_MONO.into());
    egui_phosphor::add_to_fonts(&mut fonts, egui_phosphor::Variant::Regular);
    // Arrows and other signs in the texts of a case, which the fonts above lack.
    fonts.families.entry(FontFamily::Proportional).or_default().push("Hack".into());
    let fallback = fonts.families.get(&FontFamily::Proportional).cloned().unwrap_or_default();
    for (family, face) in [("medium", F_MEDIUM), ("semibold", F_SEMIBOLD), ("bold", F_BOLD), ("italic", F_ITALIC)] {
        let mut list = vec![face.to_string()];
        list.extend(fallback.iter().cloned());
        fonts.families.insert(FontFamily::Name(family.into()), list);
    }
    // Icons inside monospace text (rare) fall back to the proportional list.
    let mono_tail: Vec<String> = fallback.iter().filter(|f| f.as_str() != F_REGULAR).cloned().collect();
    fonts.families.entry(FontFamily::Monospace).or_default().extend(mono_tail);
    ctx.set_fonts(fonts);
}

pub fn bold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("bold".into()))
}

pub fn semibold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("semibold".into()))
}

pub fn medium(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("medium".into()))
}

/// Real italics (not egui's slanted regular).
pub fn italic(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("italic".into()))
}

pub fn mono(size: f32) -> FontId {
    FontId::monospace(size)
}

pub fn regular(size: f32) -> FontId {
    FontId::proportional(size)
}

/// A view or panel heading.
pub fn headline() -> FontId {
    semibold(text::HEADLINE)
}

pub fn apply(ctx: &egui::Context, p: &Palette) {
    ctx.set_theme(if p.dark { egui::Theme::Dark } else { egui::Theme::Light });
    let mut v = if p.dark { egui::Visuals::dark() } else { egui::Visuals::light() };
    v.override_text_color = Some(c(p.text));
    v.panel_fill = c(p.bg);
    v.window_fill = c(p.surface);
    v.window_stroke = Stroke::new(tokens::STROKE_HAIRLINE, c(p.border));
    v.extreme_bg_color = c(p.surface);
    v.faint_bg_color = c(p.surface_alt);
    v.code_bg_color = c(p.surface_alt);
    v.hyperlink_color = c(p.accent_strong);
    // egui uses `selection` for every "on" state: toggles, the current view,
    // chosen list items and highlighted text. Those are neutral; yellow is
    // reserved for selected *items*, so the table and canvas set it themselves
    // (`row_selected`, `selection`).
    v.selection.bg_fill = c(p.control_on);
    v.selection.stroke = Stroke::new(tokens::STROKE_ITEM, c(p.text));
    v.warn_fg_color = c(p.accent_strong);
    v.error_fg_color = c(p.risk);
    v.window_corner_radius = CornerRadius::same(tokens::R_DIALOG);
    v.menu_corner_radius = CornerRadius::same(tokens::R_CARD);
    v.window_shadow = elevation(p, 3);
    v.popup_shadow = elevation(p, 2);
    let r = CornerRadius::same(tokens::R_CONTROL);
    let w = &mut v.widgets;
    w.noninteractive.bg_fill = c(p.surface);
    w.noninteractive.weak_bg_fill = c(p.surface);
    w.noninteractive.bg_stroke = Stroke::new(tokens::STROKE_HAIRLINE, c(p.border));
    w.noninteractive.fg_stroke = Stroke::new(tokens::STROKE_HAIRLINE, c(p.text));
    w.noninteractive.corner_radius = r;
    w.inactive.bg_fill = c(p.surface_alt);
    w.inactive.weak_bg_fill = Color32::TRANSPARENT;
    w.inactive.bg_stroke = Stroke::new(tokens::STROKE_HAIRLINE, c(p.border));
    w.inactive.fg_stroke = Stroke::new(tokens::STROKE_HAIRLINE, c(p.text));
    w.inactive.corner_radius = r;
    w.hovered.bg_fill = c(p.hover);
    w.hovered.weak_bg_fill = c(p.hover);
    w.hovered.bg_stroke = Stroke::new(tokens::STROKE_HAIRLINE, c(p.border_strong));
    w.hovered.fg_stroke = Stroke::new(tokens::STROKE_ITEM, c(p.text));
    w.hovered.corner_radius = r;
    // Pressed: neutral, like every other "on" state.
    w.active.bg_fill = c(p.control_on);
    w.active.weak_bg_fill = c(p.control_on);
    w.active.bg_stroke = Stroke::new(tokens::STROKE_HAIRLINE, c(p.border_strong));
    // egui uses `widgets.active.fg_stroke.color` for `Visuals::strong_text_color()`.
    w.active.fg_stroke = Stroke::new(tokens::STROKE_ITEM, c(p.text));
    w.active.corner_radius = r;
    w.open.bg_fill = c(p.hover);
    w.open.weak_bg_fill = c(p.hover);
    w.open.bg_stroke = Stroke::new(tokens::STROKE_HAIRLINE, c(p.border_strong));
    w.open.fg_stroke = Stroke::new(tokens::STROKE_HAIRLINE, c(p.text));
    w.open.corner_radius = r;
    ctx.set_visuals(v);

    ctx.global_style_mut(|s| {
        s.text_styles = [
            (TextStyle::Heading, headline()),
            (TextStyle::Body, regular(text::BODY)),
            (TextStyle::Button, regular(text::CONTROL)),
            (TextStyle::Small, regular(text::FOOTNOTE)),
            (TextStyle::Monospace, mono(text::MONO)),
        ]
        .into();
        s.spacing.item_spacing = egui::vec2(tokens::SP2, tokens::SP1);
        s.spacing.button_padding = egui::vec2(10.0, tokens::SP1);
        s.spacing.interact_size.y = tokens::CONTROL_HEIGHT;
        s.spacing.menu_margin = Margin::same(tokens::SP2 as i8);
        s.spacing.window_margin = Margin::same(tokens::SP4 as i8);
    });
}

/// Shadows belong to floating surfaces only. 1: HUD and popover,
/// 2: menu, 3: dialog and command palette. Regions in the window are flat.
pub fn elevation(p: &Palette, level: u8) -> egui::Shadow {
    let (y, blur, light, dark) = match level {
        1 => (2, 8, 18, 70),
        2 => (4, 14, 28, 100),
        _ => (8, 24, 40, 120),
    };
    egui::Shadow { offset: [0, y], blur, spread: 0, color: Color32::from_black_alpha(if p.dark { dark } else { light }) }
}

/// A flat region of the window (toolbar, sidebar, inspector, status bar):
/// no border, radius or shadow. egui's panel separators are the hairlines.
pub fn region(fill: Rgb, x: i8, y: i8) -> egui::Frame {
    egui::Frame::new().fill(c(fill)).inner_margin(Margin::symmetric(x, y))
}

/// A floating surface (dialog, command palette, popover on the canvas).
pub fn floating(p: &Palette, radius: u8, level: u8) -> egui::Frame {
    egui::Frame::new()
        .fill(c(p.surface))
        .stroke(Stroke::new(tokens::STROKE_HAIRLINE, c(p.border)))
        .corner_radius(CornerRadius::same(radius))
        .inner_margin(Margin::same(tokens::SP3 as i8))
        .shadow(elevation(p, level))
}

/// A dialog or the command palette.
pub fn dialog_frame(p: &Palette) -> egui::Frame {
    floating(p, tokens::R_DIALOG, 3)
}

/// A popover or floating bar on the canvas.
pub fn popover(p: &Palette) -> egui::Frame {
    floating(p, tokens::R_CARD, 1)
}

/// The one filled, banana-yellow button in a view or dialog (Medium weight).
pub fn primary_button(p: &Palette, label: impl Into<egui::WidgetText>) -> egui::Button<'static> {
    let label: egui::WidgetText = label.into();
    let text = egui::RichText::new(label.text()).font(medium(text::CONTROL)).color(c(p.on_accent));
    egui::Button::new(text).fill(c(p.accent))
}

/// A recessed block inside a region (code, a recovery key, a log excerpt).
pub fn inset(p: &Palette) -> egui::Frame {
    egui::Frame::new().fill(c(p.surface_alt)).corner_radius(CornerRadius::same(tokens::R_CONTROL)).inner_margin(Margin::same(tokens::SP2 as i8))
}

/// A calm toolbar button: subtle at rest so chrome recedes and primary/active
/// controls carry the visual hierarchy.
pub fn tool_button(text: impl Into<egui::WidgetText>) -> egui::Button<'static> {
    egui::Button::new(text).frame_when_inactive(false)
}

/// An icon-only toolbar button. Its tooltip is also its accessible name, so
/// a screen reader says "Undo" rather than an icon font's private character.
pub fn icon_button(ui: &mut egui::Ui, enabled: bool, glyph: &str, label: impl Into<String>) -> egui::Response {
    let label = label.into();
    let r = ui.add_enabled(enabled, tool_button(glyph));
    name(&r, egui::WidgetType::Button, enabled, &label);
    r.on_hover_text(label)
}

/// Give a widget whose visible text is only an icon an accessible name.
pub fn name(r: &egui::Response, kind: egui::WidgetType, enabled: bool, label: &str) {
    let label = label.to_string();
    r.widget_info(move || egui::WidgetInfo::labeled(kind, enabled, &label));
}

/// A subtle segmented tab container used by Inspector and Table tabs.
pub fn segmented_bar(ui: &mut egui::Ui, p: &Palette, add_contents: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new()
        .fill(c(p.surface_alt))
        .stroke(Stroke::new(tokens::STROKE_HAIRLINE, c(p.border)))
        .corner_radius(CornerRadius::same(tokens::R_CONTROL + 2))
        .inner_margin(Margin::same(2))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                add_contents(ui);
            });
        });
}

/// One tab inside [`segmented_bar`]. The inner radius is the bar's radius
/// minus its 2 px inset, so the corners stay concentric.
pub fn segmented_tab(ui: &mut egui::Ui, p: &Palette, selected: bool, label: &str) -> egui::Response {
    let text = egui::RichText::new(label)
        .font(if selected { semibold(text::CONTROL) } else { regular(text::CONTROL) })
        .color(c(if selected { p.text } else { p.text_muted }));
    let btn = if selected {
        egui::Button::new(text)
            .fill(c(p.surface))
            .stroke(Stroke::new(tokens::STROKE_HAIRLINE, c(p.border_strong)))
            .corner_radius(CornerRadius::same(tokens::R_CONTROL))
            .min_size(egui::vec2(0.0, tokens::CONTROL_HEIGHT - 4.0))
    } else {
        egui::Button::new(text)
            .frame_when_inactive(false)
            .corner_radius(CornerRadius::same(tokens::R_CONTROL))
            .min_size(egui::vec2(0.0, tokens::CONTROL_HEIGHT - 4.0))
    };
    ui.add(btn)
}

/// A section label: SemiBold, sentence case, muted, with more room above than below.
pub fn section(ui: &mut egui::Ui, p: &Palette, label: &str) {
    ui.add_space(tokens::SP3);
    ui.label(egui::RichText::new(label).font(semibold(text::SECTION)).color(c(p.text_muted)));
    ui.add_space(2.0);
}

/// A small non-interactive semantic pill badge (distinct from action buttons).
pub fn tag(ui: &mut egui::Ui, label: &str, fg: Rgb, bg: Rgb) -> egui::Response {
    egui::Frame::new()
        .fill(c(bg))
        .stroke(Stroke::new(tokens::STROKE_HAIRLINE, c(fg).gamma_multiply(0.45)))
        .corner_radius(CornerRadius::same(11))
        .inner_margin(Margin::symmetric(tokens::SP2 as i8, 2))
        .show(ui, |ui| {
            ui.add(
                egui::Label::new(egui::RichText::new(label).font(regular(text::FOOTNOTE)).color(c(fg)))
                    .wrap_mode(egui::TextWrapMode::Extend),
            )
        })
        .response
}

/// Rich text `LayoutJob` showing an entity kind's icon in its semantic category
/// hue followed by `label` in the primary text colour. Works natively inside
/// egui buttons, checkboxes, combo-box rows, and labels.
pub fn kind_label_job(p: &Palette, kind: bananalyst_core::model::EntityKind, label: &str, size: f32) -> egui::text::LayoutJob {
    let (fg, _) = p.kind_colours(kind);
    let mut job = egui::text::LayoutJob::default();
    job.append(
        kind_icon(kind),
        0.0,
        egui::TextFormat {
            font_id: FontId::proportional(size),
            color: c(fg),
            ..Default::default()
        },
    );
    job.append(
        &format!(" {label}"),
        0.0,
        egui::TextFormat {
            font_id: FontId::proportional(size),
            color: c(p.text),
            ..Default::default()
        },
    );
    job
}

/// The icon drawn for each kind of item (Phosphor Icons, MIT).
pub fn kind_icon(kind: bananalyst_core::model::EntityKind) -> &'static str {
    use bananalyst_core::model::EntityKind as K;
    use egui_phosphor::regular as i;
    match kind {
        K::Person => i::USER,
        K::Organisation => i::BUILDINGS,
        K::Domain => i::GLOBE,
        K::IpAddress => i::DESKTOP_TOWER,
        K::Network => i::TREE_STRUCTURE,
        K::Service => i::PLUGS,
        K::Url => i::LINK,
        K::Email => i::ENVELOPE,
        K::PhoneNumber => i::PHONE,
        K::Iban | K::BankAccount => i::BANK,
        K::CryptoAddress => i::COINS,
        K::BitcoinAddress => i::CURRENCY_BTC,
        K::EthereumAddress => i::CURRENCY_ETH,
        // Phosphor has no Tether, Solana, Tron or Monero logos: a dollar sign
        // for the dollar stablecoin, Solana's slanted bars, Tron's triangle and
        // a shield for the privacy coin. The label always names the chain.
        K::TetherAddress => i::CURRENCY_DOLLAR_SIMPLE,
        K::SolanaAddress => i::PARALLELOGRAM,
        K::TronAddress => i::TRIANGLE,
        K::MoneroAddress => i::SHIELD_CHECKERED,
        K::SwiftBic => i::SWAP,
        K::BankCode => i::SIGNPOST,
        K::PaymentCard => i::CREDIT_CARD,
        K::PaymentAccount => i::DEVICE_MOBILE,
        K::ExchangeAccount => i::STOREFRONT,
        K::SmartContract => i::FILE_CODE,
        K::Security => i::CHART_LINE_UP,
        K::CompanyNumber => i::IDENTIFICATION_BADGE,
        K::Lei => i::SEAL_CHECK,
        K::TaxId => i::PERCENT,
        K::RealEstate => i::HOUSE_LINE,
        K::Vessel => i::BOAT,
        K::Aircraft => i::AIRPLANE_TILT,
        K::Vehicle => i::CAR,
        K::ReferenceNumber => i::RECEIPT,
        K::OnlineAccount => i::USER_CIRCLE,
        // Platform logos (Phosphor Icons, MIT) name the platform an account is on.
        K::FacebookAccount => i::FACEBOOK_LOGO,
        K::InstagramAccount => i::INSTAGRAM_LOGO,
        K::TiktokAccount => i::TIKTOK_LOGO,
        K::YoutubeAccount => i::YOUTUBE_LOGO,
        K::GoogleAccount => i::GOOGLE_LOGO,
        K::XAccount => i::X_LOGO,
        K::WechatAccount => i::WECHAT_LOGO,
        K::Username => i::AT,
        K::Transaction => i::ARROWS_LEFT_RIGHT,
        K::Hash => i::FINGERPRINT,
        K::Cve => i::BUG,
        K::Certificate => i::CERTIFICATE,
        K::Document => i::FILE_TEXT,
        K::Location => i::MAP_PIN,
        K::Event => i::CALENDAR,
        K::Other => i::CIRCLE,
    }
}

fn decode_png_rgba(bytes: &[u8]) -> Option<(Vec<u8>, u32, u32)> {
    let mut dec = png::Decoder::new(std::io::Cursor::new(bytes));
    dec.set_transformations(png::Transformations::normalize_to_color8());
    let mut reader = dec.read_info().ok()?;
    let mut buf = vec![0; reader.output_buffer_size()];
    let info = reader.next_frame(&mut buf).ok()?;
    let px = &buf[..info.buffer_size()];
    let rgba: Vec<u8> = match info.color_type {
        png::ColorType::Rgba => px.to_vec(),
        png::ColorType::Rgb => px.chunks(3).flat_map(|c| [c[0], c[1], c[2], 255]).collect(),
        png::ColorType::GrayscaleAlpha => px.chunks(2).flat_map(|c| [c[0], c[0], c[0], c[1]]).collect(),
        png::ColorType::Grayscale => px.iter().flat_map(|g| [*g, *g, *g, 255]).collect(),
        png::ColorType::Indexed => return None,
    };
    Some((rgba, info.width, info.height))
}

/// The Bananalyst logo (assets/bananalyst-logo.png), decoded to RGBA.
pub fn logo_rgba() -> Option<(Vec<u8>, u32, u32)> {
    decode_png_rgba(&include_bytes!("../assets/bananalyst-logo.png")[..])
}

/// The Bananalyst desktop app icon (yellow banana on matte black,
/// assets/bananalyst-app-icon.png), decoded to RGBA.
pub fn app_icon_rgba() -> Option<(Vec<u8>, u32, u32)> {
    decode_png_rgba(&include_bytes!("../assets/bananalyst-app-icon.png")[..])
}

/// The logo as a texture, loaded once.
pub fn logo_texture(ctx: &egui::Context) -> Option<egui::TextureHandle> {
    let id = egui::Id::new("bananalyst_logo_texture");
    if let Some(t) = ctx.data(|d| d.get_temp::<egui::TextureHandle>(id)) {
        return Some(t);
    }
    let (rgba, w, h) = logo_rgba()?;
    let img = egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], &rgba);
    let t = ctx.load_texture("bananalyst-logo", img, egui::TextureOptions::LINEAR);
    ctx.data_mut(|d| d.insert_temp(id, t.clone()));
    Some(t)
}

/// The logo at a given height.
pub fn logo(ui: &mut egui::Ui, height: f32) {
    if let Some(t) = logo_texture(ui.ctx()) {
        let s = t.size_vec2();
        let w = s.x / s.y * height;
        ui.add(egui::Image::new((t.id(), egui::vec2(w, height)))).on_hover_text("Bananalyst");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every non-ASCII character written in the app's source (as a literal or
    /// a `\u{…}` escape, outside comments) can be drawn by the installed fonts.
    /// Missing ones show as empty boxes: ⇧, ⌥ and → did before this test.
    #[test]
    fn every_character_in_the_interface_has_a_glyph() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut chars: std::collections::BTreeMap<char, String> = std::collections::BTreeMap::new();
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().map(|e| e != "rs").unwrap_or(true) {
                continue;
            }
            let src = std::fs::read_to_string(&path).unwrap();
            for (n, line) in src.lines().enumerate() {
                let code = line.split("//").next().unwrap_or("");
                let mut found: Vec<char> = code.chars().filter(|c| !c.is_ascii()).collect();
                let mut rest = code;
                while let Some(i) = rest.find("\\u{") {
                    let after = &rest[i + 3..];
                    if let Some(end) = after.find('}') {
                        if let Some(ch) = u32::from_str_radix(&after[..end], 16).ok().and_then(char::from_u32) {
                            found.push(ch);
                        }
                        rest = &after[end..];
                    } else {
                        break;
                    }
                }
                for ch in found {
                    // Phosphor icons live in the private-use area.
                    if ('\u{E000}'..='\u{F8FF}').contains(&ch) {
                        continue;
                    }
                    chars.entry(ch).or_insert_with(|| format!("{}:{}", path.file_name().unwrap().to_string_lossy(), n + 1));
                }
            }
        }
        let missing: Vec<String> = without_glyph(chars.keys().copied().collect()).iter().map(|ch| format!("U+{:04X} '{ch}' at {}", *ch as u32, chars[ch])).collect();
        assert!(missing.is_empty(), "characters the fonts cannot draw (they show as boxes):\n{}", missing.join("\n"));
    }

    /// Texts from elsewhere have them, and so does a link in the case search.
    #[test]
    fn arrows_and_other_signs_in_a_case_have_a_glyph() {
        assert_eq!(without_glyph("→←↑↓⇒≈≠≤≥×÷±√∞•▸■€£¥§°©®™".chars().collect()), Vec::<char>::new());
    }

    /// Those of the characters that the fonts cannot draw.
    fn without_glyph(chars: Vec<char>) -> Vec<char> {
        // Fonts installed on the first frame are in use from the second.
        let mut frame = 0;
        let mut h = egui_kittest::Harness::new_ui_state(
            move |ui, missing: &mut Vec<char>| {
                frame += 1;
                if frame == 1 {
                    install_fonts(ui.ctx());
                    ui.ctx().request_repaint();
                    return;
                }
                *missing = ui.ctx().fonts_mut(|f| chars.iter().copied().filter(|ch| !f.has_glyph(&FontId::proportional(text::BODY), *ch)).collect());
            },
            Vec::new(),
        );
        h.run();
        h.state().clone()
    }
}
