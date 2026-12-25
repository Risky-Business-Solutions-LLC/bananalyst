//! PDF writer for the report: A4 pages with wrapped lines, bold headings, and
//! page numbers. Uses lightweight standard Helvetica for pure Latin-1/WinAnsi
//! reports, and automatically embeds a Unicode TrueType font (`Type0` /
//! `CIDFontType2` / `Identity-H` + `/ToUnicode` CMap) whenever the report
//! contains characters outside WinAnsi (Cyrillic, Greek, Arabic, CJK, etc.).

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

use flate2::write::ZlibEncoder;
use flate2::Compression;

use crate::report::{plain_text, table_cells};

const PAGE_W: f32 = 595.0;
const PAGE_H: f32 = 842.0;
const MARGIN: f32 = 56.0;

struct Line {
    text: String,
    size: f32,
    bold: bool,
    gap_before: f32,
}

fn is_winansi_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{2018}'
            | '\u{2019}'
            | '\u{201c}'
            | '\u{201d}'
            | '\u{2013}'
            | '\u{2014}'
            | '\u{2026}'
            | '\u{2022}'
            | '\u{a0}'..='\u{ff}'
    ) || (ch as u32) < 0x80
}

fn needs_unicode_font(markdown: &str, title: &str) -> bool {
    markdown.chars().any(|c| !is_winansi_char(c)) || title.chars().any(|c| !is_winansi_char(c))
}

fn pdf_utf16be_hex(s: &str) -> Vec<u8> {
    let mut out = String::from("<FEFF");
    for unit in s.encode_utf16() {
        out.push_str(&format!("{unit:04X}"));
    }
    out.push('>');
    out.into_bytes()
}

/// Candidate single-face TrueType (`.ttf`) system fonts with broad Unicode
/// coverage across macOS, Linux, and Windows.
fn find_system_unicode_ttf() -> Option<Vec<u8>> {
    const CANDIDATES: &[&str] = &[
        // macOS
        "/Library/Fonts/Arial Unicode.ttf",
        "/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
        "/System/Library/Fonts/Supplemental/Arial.ttf",
        "/System/Library/Fonts/Supplemental/DejaVuSans.ttf",
        "/System/Library/Fonts/SFNS.ttf",
        // Linux
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/TTF/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/noto/NotoSans-Regular.ttf",
        // Windows
        r"C:\Windows\Fonts\arial.ttf",
        r"C:\Windows\Fonts\segoeui.ttf",
        r"C:\Windows\Fonts\calibri.ttf",
    ];
    for p in CANDIDATES {
        let path = Path::new(p);
        if let Ok(bytes) = std::fs::read(path) {
            if let Ok(face) = ttf_parser::Face::parse(&bytes, 0) {
                // Ensure it is a TrueType outline font (has `glyf` table) suitable for CIDFontType2.
                if face.raw_face().table(ttf_parser::Tag::from_bytes(b"glyf")).is_some() {
                    return Some(bytes);
                }
            }
        }
    }
    None
}

fn winansi(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for ch in s.chars() {
        let b = match ch {
            '\u{2018}' | '\u{2019}' => b'\'',
            '\u{201c}' | '\u{201d}' => b'"',
            '\u{2013}' | '\u{2014}' => b'-',
            '\u{2026}' => b'.',
            '\u{2022}' => b'*',
            '\u{a0}'..='\u{ff}' => ch as u32 as u8,
            c if (c as u32) < 0x80 => c as u8,
            _ => b'?',
        };
        match b {
            b'(' | b')' | b'\\' => {
                out.push(b'\\');
                out.push(b);
            }
            _ => out.push(b),
        }
    }
    out
}

/// Approximate Helvetica width (average glyph width 0.5 em) for wrapping.
fn wrap(text: &str, size: f32, width: f32) -> Vec<String> {
    let max_chars = ((width / (size * 0.5)) as usize).max(20);
    let mut lines = Vec::new();
    let mut cur = String::new();
    for word in text.split_whitespace() {
        let mut w = word.to_string();
        while w.chars().count() > max_chars {
            let head: String = w.chars().take(max_chars).collect();
            if !cur.is_empty() {
                lines.push(std::mem::take(&mut cur));
            }
            lines.push(head);
            w = w.chars().skip(max_chars).collect();
        }
        if cur.chars().count() + w.chars().count() + 1 > max_chars && !cur.is_empty() {
            lines.push(std::mem::take(&mut cur));
        }
        if !cur.is_empty() {
            cur.push(' ');
        }
        cur.push_str(&w);
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

/// Turn Markdown into simple lines: headings bold and larger, list items and
/// table rows as text, emphasis markers removed. `wrap` breaks a text of a
/// size into lines of a width.
fn layout(markdown: &str, wrap: impl Fn(&str, f32, f32) -> Vec<String>) -> Vec<Line> {
    let width = PAGE_W - 2.0 * MARGIN;
    let mut out = Vec::new();
    for raw in markdown.lines() {
        let t = raw.trim_end();
        if t.trim().is_empty() {
            out.push(Line { text: String::new(), size: 6.0, bold: false, gap_before: 0.0 });
            continue;
        }
        if t.trim_start().starts_with("| ---") {
            continue;
        }
        let (size, bold, text) = if let Some(h) = t.strip_prefix("### ") {
            (12.0, true, plain_text(h))
        } else if let Some(h) = t.strip_prefix("## ") {
            (14.0, true, plain_text(h))
        } else if let Some(h) = t.strip_prefix("# ") {
            (18.0, true, plain_text(h))
        } else if t.trim_start().starts_with('|') {
            (8.5, false, table_cells(t).join("  |  "))
        } else {
            (10.0, false, plain_text(t))
        };
        for (i, l) in wrap(&text, size, width).into_iter().enumerate() {
            out.push(Line { text: l, size, bold, gap_before: if i == 0 && bold { size * 0.6 } else { 0.0 } });
        }
    }
    out
}

/// A PDF document of the report's Markdown. Automatically embeds a Unicode
/// TrueType font when non-Latin-1 characters are present (falling back to
/// Helvetica if no system TrueType font is available).
pub fn markdown_to_pdf(markdown: &str, title: &str) -> Vec<u8> {
    if needs_unicode_font(markdown, title) {
        if let Some(ttf) = find_system_unicode_ttf() {
            if let Some(pdf) = render_unicode_pdf(markdown, title, &ttf) {
                return pdf;
            }
        }
    }
    render_helvetica_pdf(markdown, title)
}

/// Render Markdown to PDF using an explicit TrueType font (`.ttf`) when
/// supplied, or Helvetica when `None` or the font cannot be parsed.
pub fn markdown_to_pdf_with_font(markdown: &str, title: &str, ttf_bytes: Option<&[u8]>) -> Vec<u8> {
    if let Some(bytes) = ttf_bytes {
        if let Some(pdf) = render_unicode_pdf(markdown, title, bytes) {
            return pdf;
        }
    }
    render_helvetica_pdf(markdown, title)
}

fn finish_pdf(objs: &[Vec<u8>], info_obj_num: usize) -> Vec<u8> {
    let mut out = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n".to_vec();
    let mut offsets = Vec::with_capacity(objs.len());
    for (i, o) in objs.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
        out.extend_from_slice(o);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes());
    for off in offsets {
        out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(format!("trailer\n<< /Size {} /Root 1 0 R /Info {info_obj_num} 0 R >>\nstartxref\n{xref}\n%%EOF\n", objs.len() + 1).as_bytes());
    out
}

fn render_helvetica_pdf(markdown: &str, title: &str) -> Vec<u8> {
    let lines = layout(markdown, wrap);
    // Paginate.
    let mut pages: Vec<Vec<(f32, &Line)>> = vec![Vec::new()];
    let mut y = PAGE_H - MARGIN;
    for l in &lines {
        let h = l.size * 1.35 + l.gap_before;
        if y - h < MARGIN + 20.0 {
            pages.push(Vec::new());
            y = PAGE_H - MARGIN;
        }
        y -= h;
        pages.last_mut().expect("page").push((y, l));
    }
    let mut objs: Vec<Vec<u8>> = Vec::new();
    // 1 catalog, 2 pages, 3 Helvetica, 4 Helvetica-Bold, 5 info, then (content, page) pairs.
    let n = pages.len();
    let kids: Vec<String> = (0..n).map(|i| format!("{} 0 R", 7 + i * 2)).collect();
    objs.push(b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());
    objs.push(format!("<< /Type /Pages /Count {n} /Kids [{}] >>", kids.join(" ")).into_bytes());
    objs.push(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".to_vec());
    objs.push(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>".to_vec());
    let mut info = b"<< /Producer (Bananalyst) /Title (".to_vec();
    info.extend(winansi(title));
    info.extend_from_slice(b") >>");
    objs.push(info);
    for (pi, page) in pages.iter().enumerate() {
        let mut c = Vec::new();
        for (y, l) in page {
            c.extend_from_slice(format!("BT /{} {} Tf {} {} Td (", if l.bold { "F2" } else { "F1" }, l.size, MARGIN, y).as_bytes());
            c.extend(winansi(&l.text));
            c.extend_from_slice(b") Tj ET\n");
        }
        c.extend_from_slice(format!("BT /F1 8 Tf {} {} Td (Page {} of {n}) Tj ET\n", PAGE_W / 2.0 - 20.0, MARGIN / 2.0, pi + 1).as_bytes());
        let mut content = format!("<< /Length {} >>\nstream\n", c.len()).into_bytes();
        content.extend(c);
        content.extend_from_slice(b"\nendstream");
        objs.push(content);
        objs.push(format!("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W} {PAGE_H}] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {} 0 R >>", 6 + pi * 2).into_bytes());
    }
    finish_pdf(&objs, 5)
}

fn build_tounicode_cmap(gid_to_char: &BTreeMap<u16, char>) -> Vec<u8> {
    let mut cmap = String::from(
        "/CIDInit /ProcSet findresource begin\n\
         12 dict begin\n\
         begincmap\n\
         /CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n\
         /CMapName /Adobe-Identity-UCS def\n\
         /CMapType 2 def\n\
         1 begincodespacerange\n\
         <0000> <FFFF>\n\
         endcodespacerange\n",
    );
    let entries: Vec<(u16, char)> = gid_to_char.iter().map(|(&g, &c)| (g, c)).collect();
    for chunk in entries.chunks(100) {
        cmap.push_str(&format!("{} beginbfchar\n", chunk.len()));
        for &(gid, ch) in chunk {
            let mut hex_u16 = String::new();
            for unit in ch.encode_utf16(&mut [0u16; 2]) {
                hex_u16.push_str(&format!("{unit:04X}"));
            }
            cmap.push_str(&format!("<{gid:04X}> <{hex_u16}>\n"));
        }
        cmap.push_str("endbfchar\n");
    }
    cmap.push_str("endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n");
    cmap.into_bytes()
}

fn render_unicode_pdf(markdown: &str, title: &str, ttf_bytes: &[u8]) -> Option<Vec<u8>> {
    let face = ttf_parser::Face::parse(ttf_bytes, 0).ok()?;
    let upem = face.units_per_em().max(1) as f32;
    let scale = 1000.0 / upem;

    let glyph_w = |ch: char| -> (u16, u32) {
        let gid = face.glyph_index(ch).map(|g| g.0).unwrap_or(0);
        let adv = face.glyph_hor_advance(ttf_parser::GlyphId(gid)).unwrap_or((upem * 0.5) as u16);
        (gid, (adv as f32 * scale).round() as u32)
    };

    // Wrap text using actual TrueType advance widths.
    let wrap_unicode = |text: &str, size: f32, max_w: f32| -> Vec<String> {
        let space_w = glyph_w(' ').1 as f32 * size / 1000.0;
        let word_w = |w: &str| -> f32 { w.chars().map(|c| glyph_w(c).1 as f32 * size / 1000.0).sum() };
        let mut lines = Vec::new();
        let mut cur = String::new();
        let mut cur_w = 0.0f32;
        for word in text.split_whitespace() {
            let ww = word_w(word);
            if ww > max_w {
                if !cur.is_empty() {
                    lines.push(std::mem::take(&mut cur));
                    cur_w = 0.0;
                }
                let mut part = String::new();
                let mut pw = 0.0f32;
                for ch in word.chars() {
                    let cw = glyph_w(ch).1 as f32 * size / 1000.0;
                    if !part.is_empty() && pw + cw > max_w {
                        lines.push(std::mem::take(&mut part));
                        pw = 0.0;
                    }
                    part.push(ch);
                    pw += cw;
                }
                if !part.is_empty() {
                    cur = part;
                    cur_w = pw;
                }
                continue;
            }
            if !cur.is_empty() && cur_w + space_w + ww > max_w {
                lines.push(std::mem::take(&mut cur));
                cur_w = 0.0;
            }
            if !cur.is_empty() {
                cur.push(' ');
                cur_w += space_w;
            }
            cur.push_str(word);
            cur_w += ww;
        }
        if !cur.is_empty() {
            lines.push(cur);
        }
        if lines.is_empty() {
            lines.push(String::new());
        }
        lines
    };

    // Layout lines with real widths.
    let lines = layout(markdown, wrap_unicode);

    // Paginate.
    let mut pages: Vec<Vec<(f32, &Line)>> = vec![Vec::new()];
    let mut y = PAGE_H - MARGIN;
    for l in &lines {
        let h = l.size * 1.35 + l.gap_before;
        if y - h < MARGIN + 20.0 {
            pages.push(Vec::new());
            y = PAGE_H - MARGIN;
        }
        y -= h;
        pages.last_mut().expect("page").push((y, l));
    }

    // Collect glyph mappings and encode page content streams.
    let mut gid_widths: BTreeMap<u16, u32> = BTreeMap::new();
    let mut gid_to_char: BTreeMap<u16, char> = BTreeMap::new();
    let mut encode_hex = |s: &str| -> String {
        let mut hex = String::with_capacity(s.len() * 4 + 2);
        hex.push('<');
        for ch in s.chars() {
            let (gid, w) = glyph_w(ch);
            gid_widths.insert(gid, w);
            gid_to_char.entry(gid).or_insert(ch);
            hex.push_str(&format!("{gid:04X}"));
        }
        hex.push('>');
        hex
    };

    let n = pages.len();
    let mut page_streams: Vec<Vec<u8>> = Vec::with_capacity(n);
    for (pi, page) in pages.iter().enumerate() {
        let mut c = Vec::new();
        for (y, l) in page {
            let hex = encode_hex(&l.text);
            if l.bold {
                // Synthetic crisp bold via fill + hairline stroke (2 Tr) so only one font is embedded.
                c.extend_from_slice(format!("BT /F1 {} Tf 2 Tr {} w {} {} Td {hex} Tj 0 Tr ET\n", l.size, l.size * 0.025, MARGIN, y).as_bytes());
            } else {
                c.extend_from_slice(format!("BT /F1 {} Tf {} {} Td {hex} Tj ET\n", l.size, MARGIN, y).as_bytes());
            }
        }
        let footer = encode_hex(&format!("Page {} of {n}", pi + 1));
        c.extend_from_slice(format!("BT /F1 8 Tf {} {} Td {footer} Tj ET\n", PAGE_W / 2.0 - 20.0, MARGIN / 2.0).as_bytes());
        page_streams.push(c);
    }

    // Compress TrueType font and ToUnicode CMap with FlateDecode.
    let mut font_enc = ZlibEncoder::new(Vec::new(), Compression::default());
    font_enc.write_all(ttf_bytes).ok()?;
    let font_compressed = font_enc.finish().ok()?;

    let cmap_raw = build_tounicode_cmap(&gid_to_char);
    let mut cmap_enc = ZlibEncoder::new(Vec::new(), Compression::default());
    cmap_enc.write_all(&cmap_raw).ok()?;
    let cmap_compressed = cmap_enc.finish().ok()?;

    let bbox = face.global_bounding_box();
    let ascent = (face.ascender() as f32 * scale).round() as i32;
    let descent = (face.descender() as f32 * scale).round() as i32;
    let cap_height = (face.capital_height().unwrap_or(face.ascender()) as f32 * scale).round() as i32;
    let bx0 = (bbox.x_min as f32 * scale).round() as i32;
    let by0 = (bbox.y_min as f32 * scale).round() as i32;
    let bx1 = (bbox.x_max as f32 * scale).round() as i32;
    let by1 = (bbox.y_max as f32 * scale).round() as i32;

    let mut widths = String::new();
    for (gid, w) in &gid_widths {
        widths.push_str(&format!("{gid} [{w}] "));
    }

    // Object numbering:
    // 1 Catalog, 2 Pages, 3 Type0 Font, 4 CIDFontType2, 5 FontDescriptor,
    // 6 FontFile2, 7 ToUnicode CMap, 8 Info, then (9+2*i content, 10+2*i page).
    let mut objs: Vec<Vec<u8>> = Vec::new();
    let kids: Vec<String> = (0..n).map(|i| format!("{} 0 R", 10 + i * 2)).collect();
    objs.push(b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());
    objs.push(format!("<< /Type /Pages /Count {n} /Kids [{}] >>", kids.join(" ")).into_bytes());
    objs.push(b"<< /Type /Font /Subtype /Type0 /BaseFont /BananalystUnicode /Encoding /Identity-H /DescendantFonts [4 0 R] /ToUnicode 7 0 R >>".to_vec());
    objs.push(
        format!(
            "<< /Type /Font /Subtype /CIDFontType2 /BaseFont /BananalystUnicode \
             /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> \
             /FontDescriptor 5 0 R /CIDToGIDMap /Identity /DW 500 /W [{widths}] >>"
        )
        .into_bytes(),
    );
    objs.push(
        format!(
            "<< /Type /FontDescriptor /FontName /BananalystUnicode /Flags 32 \
             /FontBBox [{bx0} {by0} {bx1} {by1}] /ItalicAngle 0 /Ascent {ascent} \
             /Descent {descent} /CapHeight {cap_height} /StemV 80 /FontFile2 6 0 R >>"
        )
        .into_bytes(),
    );
    let mut font_obj = format!("<< /Length {} /Length1 {} /Filter /FlateDecode >>\nstream\n", font_compressed.len(), ttf_bytes.len()).into_bytes();
    font_obj.extend_from_slice(&font_compressed);
    font_obj.extend_from_slice(b"\nendstream");
    objs.push(font_obj);

    let mut cmap_obj = format!("<< /Length {} /Filter /FlateDecode >>\nstream\n", cmap_compressed.len()).into_bytes();
    cmap_obj.extend_from_slice(&cmap_compressed);
    cmap_obj.extend_from_slice(b"\nendstream");
    objs.push(cmap_obj);

    let mut info = b"<< /Producer (Bananalyst) /Title ".to_vec();
    info.extend_from_slice(&pdf_utf16be_hex(title));
    info.extend_from_slice(b" >>");
    objs.push(info);

    for (pi, c) in page_streams.into_iter().enumerate() {
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&c).ok()?;
        let comp = enc.finish().ok()?;
        let mut content = format!("<< /Length {} /Filter /FlateDecode >>\nstream\n", comp.len()).into_bytes();
        content.extend_from_slice(&comp);
        content.extend_from_slice(b"\nendstream");
        objs.push(content);
        objs.push(format!("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W} {PAGE_H}] /Resources << /Font << /F1 3 0 R >> >> /Contents {} 0 R >>", 9 + pi * 2).into_bytes());
    }

    Some(finish_pdf(&objs, 8))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canvas::NewItem;
    use crate::case::{Case, ItemRef};
    use crate::model::{EntityKind, ReviewStatus};

    #[test]
    fn pdf_structure() {
        let md = format!("# Case (sample)\n\nSome text with (brackets) and a \u{201c}quote\u{201d}.\n\n## Findings\n\n{}\n", "word ".repeat(3000));
        let pdf = markdown_to_pdf(&md, "Case");
        let text = String::from_utf8_lossy(&pdf);
        assert!(text.starts_with("%PDF-1.4"));
        assert!(text.trim_end().ends_with("%%EOF"));
        assert!(text.contains("/Count "));
        assert!(text.contains("\\(brackets\\)"));
        // The cross-reference table points at each object.
        let xref_at: usize = text.rsplit("startxref\n").next().unwrap().lines().next().unwrap().parse().unwrap();
        assert!(pdf[xref_at..].starts_with(b"xref"));
        let pages = text.matches("/Type /Page ").count();
        assert!(pages >= 2, "long text spans pages");
    }

    /// The report escapes what Markdown would read as a mark. The PDF has to
    /// undo that, and only that: "john_" is another account than "john".
    #[test]
    fn names_are_printed_as_they_are() {
        const NAMES: [&str; 6] = ["john_", "__init__", "a*b**", "C# [`x`] <y> | z", r"HARBOR\jane", r"\_/"];
        let mut case = Case::new("Case_", "S.A.");
        for name in NAMES {
            let id = case.add_item(NewItem::new(EntityKind::Organisation, name)).unwrap();
            case.set_review(ItemRef::Entity(id), ReviewStatus::Confirmed).unwrap();
        }
        let markdown = crate::report::build_markdown(&case) + "\n| Lookup | Inputs |\n| --- | --- |\n| Whois | a\\|b\\_ |\n";
        let lines: Vec<String> = layout(&markdown, |text, _, _| vec![text.to_string()]).into_iter().map(|l| l.text).collect();
        assert_eq!(lines[0], "Case_");
        assert!(lines[2].starts_with("Draft report") && lines[2].ends_with("Hashes are SHA-256."), "{}", lines[2]);
        assert!(lines.contains(&"Organisation".to_string()), "{lines:#?}");
        for name in NAMES {
            assert!(lines.iter().any(|l| l.starts_with(&format!("- {name} \u{2014} grade "))), "{name} in {lines:#?}");
        }
        assert_eq!(lines[lines.len() - 2..], ["Lookup  |  Inputs", "Whois  |  a|b_"]);
    }

    #[test]
    fn unicode_pdf_embeds_type0_font_when_ttf_available() {
        let md = "# Расследование — Έρευνα — 調査\n\nCyrillic: Алексей Иванов\nGreek: Αθήνα\nCJK: 東京\n";
        let pdf = markdown_to_pdf(md, "Расследование");
        let text = String::from_utf8_lossy(&pdf);
        assert!(text.starts_with("%PDF-1.4"));
        assert!(text.trim_end().ends_with("%%EOF"));
        let xref_at: usize = text.rsplit("startxref\n").next().unwrap().lines().next().unwrap().parse().unwrap();
        assert!(pdf[xref_at..].starts_with(b"xref"));
        // On hosts with a system Unicode TrueType font (macOS/Linux/Windows desktops),
        // Type0 / CIDFontType2 + ToUnicode must be used instead of WinAnsi Helvetica.
        if find_system_unicode_ttf().is_some() {
            assert!(text.contains("/Subtype /Type0"));
            assert!(text.contains("/Subtype /CIDFontType2"));
            assert!(text.contains("/ToUnicode "));
        }
    }
}
