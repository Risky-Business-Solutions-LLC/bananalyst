//! Colour tokens for the light and dark themes, with WCAG 2.1 contrast
//! helpers. Colour is organised into two orthogonal channels:
//!
//! 1. **Entity-type families** (`cat_*` / `cat_*_bg`) — six distinct, WCAG-AA
//!    hues so investigators can read type density at a glance on the canvas,
//!    in the sidebar, and in the table:
//!    * `cat_people`   People, organisations, and locations (indigo)
//!    * `cat_identity` Emails, phones, usernames, and accounts (plum)
//!    * `cat_infra`    Domains, URLs, IPs, networks, services, certs (ocean teal)
//!    * `cat_money`    IBANs, bank accounts, crypto addresses, transfers (emerald)
//!    * `cat_threat`   Hashes and CVEs (burnt rust)
//!    * `cat_other`    Documents, events, and other items (warm umber)
//! 2. **Status & chrome meanings** (layered orthogonally via halos, stroke
//!    patterns, and badges so they never erase an item's entity type):
//!    * `risk`         watch-list and risk hits only (crimson + warning icon)
//!    * `unreviewed`   items not yet confirmed (dashed outline + hollow badge)
//!    * `ai`           AI-generated items (royal blue `AI` tag / corner dot)
//!    * `accent`       banana yellow, for the app's own chrome (selection ring,
//!      active toggles); never for a data meaning
//!
//! Every meaning is also shown without colour (distinct type icons, a dashed
//! outline for unreviewed, an "AI" tag, a warning icon for watch-list hits)
//! so colour is never the only cue (WCAG 1.4.1).

use crate::model::EntityKind;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rgb(pub u8, pub u8, pub u8);

impl Rgb {
    pub const fn hex(v: u32) -> Rgb {
        Rgb((v >> 16) as u8, (v >> 8) as u8, v as u8)
    }

    /// WCAG 2.1 relative luminance.
    pub fn luminance(self) -> f64 {
        fn ch(c: u8) -> f64 {
            let s = c as f64 / 255.0;
            if s <= 0.04045 {
                s / 12.92
            } else {
                ((s + 0.055) / 1.055).powf(2.4)
            }
        }
        0.2126 * ch(self.0) + 0.7152 * ch(self.1) + 0.0722 * ch(self.2)
    }

    /// Hue in degrees (0–360).
    pub fn hue(self) -> f64 {
        let (r, g, b) = (self.0 as f64 / 255.0, self.1 as f64 / 255.0, self.2 as f64 / 255.0);
        let max = r.max(g).max(b);
        let min = r.min(g).min(b);
        let d = max - min;
        if d == 0.0 {
            return 0.0;
        }
        let h = if max == r {
            ((g - b) / d).rem_euclid(6.0)
        } else if max == g {
            (b - r) / d + 2.0
        } else {
            (r - g) / d + 4.0
        };
        h * 60.0
    }
}

/// WCAG 2.1 contrast ratio between two colours (1–21).
pub fn contrast(a: Rgb, b: Rgb) -> f64 {
    let (la, lb) = (a.luminance(), b.luminance());
    let (hi, lo) = if la > lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

/// `fg` drawn at `alpha` over `bg`, as the screen shows it.
pub fn blend(fg: Rgb, bg: Rgb, alpha: f32) -> Rgb {
    let a = alpha.clamp(0.0, 1.0);
    let mix = |f: u8, b: u8| (f as f32 * a + b as f32 * (1.0 - a)).round() as u8;
    Rgb(mix(fg.0, bg.0), mix(fg.1, bg.1), mix(fg.2, bg.2))
}

pub fn hue_distance(a: Rgb, b: Rgb) -> f64 {
    let d = (a.hue() - b.hue()).abs();
    d.min(360.0 - d)
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Palette {
    pub dark: bool,
    /// Window background.
    pub bg: Rgb,
    /// Panels and cards.
    pub surface: Rgb,
    /// Toolbar buttons, headers, alternate rows.
    pub surface_alt: Rgb,
    /// Hairlines between areas.
    pub border: Rgb,
    /// Outlines that identify a control or node (≥ 3:1 against surfaces).
    pub border_strong: Rgb,
    pub text: Rgb,
    pub text_muted: Rgb,
    /// Banana yellow: active toggles and primary buttons (with `on_accent` text).
    pub accent: Rgb,
    pub on_accent: Rgb,
    /// Selection background.
    pub accent_soft: Rgb,
    /// Focus ring and accent-coloured text.
    pub accent_strong: Rgb,
    pub risk: Rgb,
    pub risk_bg: Rgb,
    pub unreviewed: Rgb,
    pub unreviewed_bg: Rgb,
    pub ai: Rgb,
    pub ai_bg: Rgb,
    /// Board edges.
    pub edge: Rgb,
    /// Selection ring (outer, banana yellow). Selection is the only meaning
    /// yellow carries on the canvas and in the table.
    pub selection: Rgb,
    /// Thin ring just inside `selection`, and the core of a selected link.
    /// Together the pair reads against any surface and against plain links.
    pub selection_inner: Rgb,
    /// A selected row in a list or table (distinct from striped rows).
    pub row_selected: Rgb,
    /// Hover tint: neutral, so hovering never looks like selection.
    pub hover: Rgb,
    /// An "on" control (active toggle, current view, chosen list item):
    /// neutral, because yellow means selection only.
    pub control_on: Rgb,
    /// How far Spotlight may fade items it leaves out (alpha). The floor
    /// keeps faded labels and outlines at 3:1 or better. Risk is never faded.
    pub spotlight_dim: f32,
    /// Entity-type family hues (foreground + soft wash), tuned per theme.
    pub cat_people: Rgb,
    pub cat_people_bg: Rgb,
    pub cat_identity: Rgb,
    pub cat_identity_bg: Rgb,
    pub cat_infra: Rgb,
    pub cat_infra_bg: Rgb,
    pub cat_money: Rgb,
    pub cat_money_bg: Rgb,
    pub cat_threat: Rgb,
    pub cat_threat_bg: Rgb,
    pub cat_other: Rgb,
    pub cat_other_bg: Rgb,
}

impl Palette {
    /// Light: banana cream and peel yellow, ripe-brown text.
    pub const LIGHT: Palette = Palette {
        dark: false,
        bg: Rgb::hex(0xFBF5DF),
        surface: Rgb::hex(0xFFFCF0),
        surface_alt: Rgb::hex(0xF6EBC4),
        border: Rgb::hex(0xE6D79E),
        border_strong: Rgb::hex(0x8A7638),
        text: Rgb::hex(0x2B2210),
        text_muted: Rgb::hex(0x5C4D22),
        accent: Rgb::hex(0xF7C924),
        on_accent: Rgb::hex(0x2B2210),
        accent_soft: Rgb::hex(0xFFEFA8),
        accent_strong: Rgb::hex(0x765500),
        risk: Rgb::hex(0xB3203A),
        risk_bg: Rgb::hex(0xFBE3E7),
        unreviewed: Rgb::hex(0x00695F),
        unreviewed_bg: Rgb::hex(0xDDF2EF),
        ai: Rgb::hex(0x2350C4),
        ai_bg: Rgb::hex(0xE3EAFB),
        edge: Rgb::hex(0x8C7B44),
        selection: Rgb::hex(0xF7C924),
        selection_inner: Rgb::hex(0x2B2210),
        row_selected: Rgb::hex(0xF7C924),
        hover: Rgb::hex(0xF2EFE3),
        control_on: Rgb::hex(0xD9D5C8),
        spotlight_dim: 0.67,
        cat_people: Rgb::hex(0x2E47A3),
        cat_people_bg: Rgb::hex(0xE7ECFC),
        cat_identity: Rgb::hex(0x762B8C),
        cat_identity_bg: Rgb::hex(0xF4E7F8),
        cat_infra: Rgb::hex(0x0A6075),
        cat_infra_bg: Rgb::hex(0xDDF1F6),
        cat_money: Rgb::hex(0x1B6B30),
        cat_money_bg: Rgb::hex(0xE0F3E5),
        cat_threat: Rgb::hex(0xA63D12),
        cat_threat_bg: Rgb::hex(0xFBE9E1),
        cat_other: Rgb::hex(0x5C4C30),
        cat_other_bg: Rgb::hex(0xF2EBDC),
    };

    /// Dark: ripe-peel browns with the same banana yellow.
    pub const DARK: Palette = Palette {
        dark: true,
        bg: Rgb::hex(0x17130A),
        surface: Rgb::hex(0x211B0F),
        surface_alt: Rgb::hex(0x2D2615),
        border: Rgb::hex(0x4A4020),
        border_strong: Rgb::hex(0x9C8B52),
        text: Rgb::hex(0xFBF3D8),
        text_muted: Rgb::hex(0xCDBF8E),
        accent: Rgb::hex(0xF7C924),
        on_accent: Rgb::hex(0x2B2210),
        accent_soft: Rgb::hex(0x4E3F0C),
        accent_strong: Rgb::hex(0xF7C924),
        risk: Rgb::hex(0xFF8A9A),
        risk_bg: Rgb::hex(0x4B1A24),
        unreviewed: Rgb::hex(0x4FD2C2),
        unreviewed_bg: Rgb::hex(0x10393A),
        ai: Rgb::hex(0x93B2FF),
        ai_bg: Rgb::hex(0x1D2A4C),
        edge: Rgb::hex(0x928352),
        selection: Rgb::hex(0xF7C924),
        selection_inner: Rgb::hex(0x17130A),
        row_selected: Rgb::hex(0x6B560F),
        hover: Rgb::hex(0x2E281B),
        control_on: Rgb::hex(0x443E2F),
        spotlight_dim: 0.5,
        cat_people: Rgb::hex(0x9BB0FF),
        cat_people_bg: Rgb::hex(0x1E284A),
        cat_identity: Rgb::hex(0xE09EF5),
        cat_identity_bg: Rgb::hex(0x361E40),
        cat_infra: Rgb::hex(0x5DD2EC),
        cat_infra_bg: Rgb::hex(0x10343E),
        cat_money: Rgb::hex(0x6EE08B),
        cat_money_bg: Rgb::hex(0x14381E),
        cat_threat: Rgb::hex(0xFF9C6B),
        cat_threat_bg: Rgb::hex(0x442213),
        cat_other: Rgb::hex(0xD1C3A1),
        cat_other_bg: Rgb::hex(0x30291B),
    };

    pub fn get(dark: bool) -> Palette {
        if dark {
            Palette::DARK
        } else {
            Palette::LIGHT
        }
    }

    /// Foreground and soft-background tint for an entity-type group name
    /// (matching [`EntityKind::GROUPS`]).
    pub fn group_colours(self, group: &str) -> (Rgb, Rgb) {
        match group {
            "People and places" => (self.cat_people, self.cat_people_bg),
            "Identity and contact" => (self.cat_identity, self.cat_identity_bg),
            "Infrastructure" => (self.cat_infra, self.cat_infra_bg),
            "Money" => (self.cat_money, self.cat_money_bg),
            "Threats" => (self.cat_threat, self.cat_threat_bg),
            _ => (self.cat_other, self.cat_other_bg),
        }
    }

    /// Foreground and soft-background tint for an [`EntityKind`].
    pub fn kind_colours(self, kind: EntityKind) -> (Rgb, Rgb) {
        self.group_colours(kind.group())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AA_TEXT: f64 = 4.5;
    const AA_UI: f64 = 3.0;

    fn check(p: &Palette) {
        let name = if p.dark { "dark" } else { "light" };
        let text_pairs = [
            ("text/bg", p.text, p.bg),
            ("text/surface", p.text, p.surface),
            ("text/surface_alt", p.text, p.surface_alt),
            ("text/accent_soft", p.text, p.accent_soft),
            ("muted/bg", p.text_muted, p.bg),
            ("muted/surface", p.text_muted, p.surface),
            ("muted/surface_alt", p.text_muted, p.surface_alt),
            ("on_accent/accent", p.on_accent, p.accent),
            ("accent_strong/surface", p.accent_strong, p.surface),
            ("risk/surface", p.risk, p.surface),
            ("risk/risk_bg", p.risk, p.risk_bg),
            ("text/risk_bg", p.text, p.risk_bg),
            ("unreviewed/surface", p.unreviewed, p.surface),
            ("unreviewed/unreviewed_bg", p.unreviewed, p.unreviewed_bg),
            ("text/unreviewed_bg", p.text, p.unreviewed_bg),
            ("ai/surface", p.ai, p.surface),
            ("ai/ai_bg", p.ai, p.ai_bg),
            ("text/ai_bg", p.text, p.ai_bg),
            ("cat_people/surface", p.cat_people, p.surface),
            ("cat_people/bg", p.cat_people, p.bg),
            ("cat_people/cat_people_bg", p.cat_people, p.cat_people_bg),
            ("text/cat_people_bg", p.text, p.cat_people_bg),
            ("cat_identity/surface", p.cat_identity, p.surface),
            ("cat_identity/bg", p.cat_identity, p.bg),
            ("cat_identity/cat_identity_bg", p.cat_identity, p.cat_identity_bg),
            ("text/cat_identity_bg", p.text, p.cat_identity_bg),
            ("cat_infra/surface", p.cat_infra, p.surface),
            ("cat_infra/bg", p.cat_infra, p.bg),
            ("cat_infra/cat_infra_bg", p.cat_infra, p.cat_infra_bg),
            ("text/cat_infra_bg", p.text, p.cat_infra_bg),
            ("cat_money/surface", p.cat_money, p.surface),
            ("cat_money/bg", p.cat_money, p.bg),
            ("cat_money/cat_money_bg", p.cat_money, p.cat_money_bg),
            ("text/cat_money_bg", p.text, p.cat_money_bg),
            ("cat_threat/surface", p.cat_threat, p.surface),
            ("cat_threat/bg", p.cat_threat, p.bg),
            ("cat_threat/cat_threat_bg", p.cat_threat, p.cat_threat_bg),
            ("text/cat_threat_bg", p.text, p.cat_threat_bg),
            ("cat_other/surface", p.cat_other, p.surface),
            ("cat_other/bg", p.cat_other, p.bg),
            ("cat_other/cat_other_bg", p.cat_other, p.cat_other_bg),
            ("text/cat_other_bg", p.text, p.cat_other_bg),
        ];
        for (label, fg, bg) in text_pairs {
            let c = contrast(fg, bg);
            assert!(c >= AA_TEXT, "{name} theme: {label} contrast {c:.2} is below {AA_TEXT}");
        }
        let ui_pairs = [
            ("border_strong/surface", p.border_strong, p.surface),
            ("border_strong/bg", p.border_strong, p.bg),
            ("edge/surface", p.edge, p.surface),
            ("risk/bg", p.risk, p.bg),
            ("unreviewed/bg", p.unreviewed, p.bg),
            ("ai/bg", p.ai, p.bg),
        ];
        for (label, fg, bg) in ui_pairs {
            let c = contrast(fg, bg);
            assert!(c >= AA_UI, "{name} theme: {label} contrast {c:.2} is below {AA_UI}");
        }
    }

    #[test]
    fn light_theme_meets_wcag_aa() {
        check(&Palette::LIGHT);
    }

    #[test]
    fn dark_theme_meets_wcag_aa() {
        check(&Palette::DARK);
    }

    #[test]
    fn meaning_colours_are_distinct() {
        for p in [Palette::LIGHT, Palette::DARK] {
            let meanings = [("risk", p.risk), ("unreviewed", p.unreviewed), ("ai", p.ai), ("accent", p.accent)];
            for i in 0..meanings.len() {
                for j in i + 1..meanings.len() {
                    let d = hue_distance(meanings[i].1, meanings[j].1);
                    assert!(d >= 40.0, "{} and {} hues are only {d:.0}° apart", meanings[i].0, meanings[j].0);
                }
            }
        }
    }

    #[test]
    fn entity_category_hues_are_distinct() {
        for p in [Palette::LIGHT, Palette::DARK] {
            let cats = [
                ("people", p.cat_people),
                ("identity", p.cat_identity),
                ("infra", p.cat_infra),
                ("money", p.cat_money),
                ("threat", p.cat_threat),
                ("risk", p.risk),
                ("accent", p.accent),
            ];
            for i in 0..cats.len() {
                for j in i + 1..cats.len() {
                    let d = hue_distance(cats[i].1, cats[j].1);
                    assert!(
                        d >= 26.0,
                        "{} theme: {} ({:.0}°) and {} ({:.0}°) hues are only {d:.0}° apart",
                        if p.dark { "dark" } else { "light" },
                        cats[i].0,
                        cats[i].1.hue(),
                        cats[j].0,
                        cats[j].1.hue()
                    );
                }
            }
        }
    }

    #[test]
    fn selection_reads_against_surfaces_and_links() {
        for p in [Palette::LIGHT, Palette::DARK] {
            let name = if p.dark { "dark" } else { "light" };
            // The two-tone ring: at least one of its rings reaches 3:1 against
            // every surface, and the two rings are distinct from each other.
            for (label, bg) in [("bg", p.bg), ("surface", p.surface), ("surface_alt", p.surface_alt)] {
                let best = contrast(p.selection, bg).max(contrast(p.selection_inner, bg));
                assert!(best >= AA_UI, "{name} theme: selection ring on {label} is only {best:.2}:1");
            }
            let pair = contrast(p.selection, p.selection_inner);
            assert!(pair >= AA_UI, "{name} theme: selection rings differ by only {pair:.2}:1");
            // A selected link's core stands apart from ordinary links.
            let link = contrast(p.selection_inner, p.edge);
            assert!(link >= AA_UI, "{name} theme: selected link vs link is only {link:.2}:1");
        }
    }

    #[test]
    fn selected_rows_hover_and_stripes_are_distinguishable() {
        for p in [Palette::LIGHT, Palette::DARK] {
            let name = if p.dark { "dark" } else { "light" };
            let t = contrast(p.text, p.row_selected);
            assert!(t >= AA_TEXT, "{name} theme: text on a selected row is {t:.2}:1");
            let t = contrast(p.text, p.hover);
            assert!(t >= AA_TEXT, "{name} theme: text on hover is {t:.2}:1");
            for (label, other) in [("surface", p.surface), ("surface_alt (stripe)", p.surface_alt), ("hover", p.hover)] {
                let d = contrast(p.row_selected, other);
                assert!(d >= 1.3, "{name} theme: selected row vs {label} is only {d:.2}:1");
            }
            // Hover is neutral: it never borrows the selection's yellow.
            let (sh, ss) = (saturation(p.hover), saturation(p.selection));
            assert!(sh < ss * 0.5, "{name} theme: hover saturation {sh:.2} is too close to selection's {ss:.2}");
        }
    }

    #[test]
    fn controls_that_are_on_are_neutral_and_visible() {
        for p in [Palette::LIGHT, Palette::DARK] {
            let name = if p.dark { "dark" } else { "light" };
            let t = contrast(p.text, p.control_on);
            assert!(t >= AA_TEXT, "{name} theme: text on an on-control is {t:.2}:1");
            for (label, other, min) in [("bg", p.bg, 1.3), ("surface", p.surface, 1.3), ("hover", p.hover, 1.25)] {
                let d = contrast(p.control_on, other);
                assert!(d >= min, "{name} theme: on-control vs {label} is only {d:.2}:1");
            }
            let (so, ss) = (saturation(p.control_on), saturation(p.selection));
            assert!(so < ss * 0.5, "{name} theme: on-control saturation {so:.2} reads as selection yellow");
        }
    }

    #[test]
    fn spotlight_keeps_faded_items_readable() {
        for p in [Palette::LIGHT, Palette::DARK] {
            let name = if p.dark { "dark" } else { "light" };
            let fg = [
                ("text", p.text),
                ("people", p.cat_people),
                ("identity", p.cat_identity),
                ("infra", p.cat_infra),
                ("money", p.cat_money),
                ("threat", p.cat_threat),
                ("other", p.cat_other),
            ];
            for (label, c) in fg {
                for (bl, bg) in [("bg", p.bg), ("surface", p.surface)] {
                    let r = contrast(blend(c, bg, p.spotlight_dim), bg);
                    assert!(r >= AA_UI, "{name} theme: faded {label} on {bl} is {r:.2}:1");
                }
            }
        }
    }

    fn saturation(c: Rgb) -> f64 {
        let (r, g, b) = (c.0 as f64 / 255.0, c.1 as f64 / 255.0, c.2 as f64 / 255.0);
        let (max, min) = (r.max(g).max(b), r.min(g).min(b));
        let l = (max + min) / 2.0;
        if max == min {
            0.0
        } else {
            (max - min) / (1.0 - (2.0 * l - 1.0).abs())
        }
    }

    #[test]
    fn contrast_reference_values() {
        assert!((contrast(Rgb::hex(0x000000), Rgb::hex(0xFFFFFF)) - 21.0).abs() < 1e-9);
        assert!((contrast(Rgb::hex(0x777777), Rgb::hex(0xFFFFFF)) - 4.48).abs() < 0.01);
    }
}
