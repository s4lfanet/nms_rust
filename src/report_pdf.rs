//! PDF tabel laporan dengan tata letak yang sama dengan `_pdf_response`
//! (fpdf2: A4 mendatar, Helvetica, garis tepi tiap sel). Keluarannya ASCII.

use std::fmt::Write;

/// Satuan titik per milimeter.
const K: f64 = 72.0 / 25.4;
const WIDTH: f64 = 297.0;
const HEIGHT: f64 = 210.0;
const MARGIN: f64 = 28.35 / K;
const WHITE: &str = "1 1 1";
const BLACK: &str = "0 0 0";
const HEADER: &str = "0.118 0.161 0.231";
const STRIPE: &str = "0.941 0.941 0.941";

/// Lebar Helvetica (per 1000) untuk karakter 32..=126.
const WIDTHS: [u16; 95] = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556,
    556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667,
    611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667,
    667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500,
    222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
];

#[derive(Clone, Copy)]
enum Font {
    Bold = 1,
    Regular = 2,
    Italic = 3,
}

/// Font inti hanya memuat Latin-1; selain itu Python yang menjawab.
pub fn printable(text: &str) -> bool {
    text.chars()
        .all(|c| matches!(c, ' '..='~' | '\u{a0}'..='\u{ff}'))
}

fn escaped(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        match c {
            '(' | ')' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            ' '..='~' => out.push(c),
            _ => {
                let _ = write!(out, "\\{:03o}", c as u32);
            }
        }
    }
    out
}

struct Doc {
    pages: Vec<String>,
    y: f64,
}

impl Doc {
    fn page(&mut self) {
        self.pages.push("0.57 w\n".into());
        self.y = MARGIN;
    }

    /// Teks pada sel dengan tepi kiri `x` di baris sekarang.
    fn text(&mut self, x: f64, height: f64, font: Font, size: f64, color: &str, text: &str) {
        if text.is_empty() {
            return;
        }
        let baseline = self.y + 0.5 * height + 0.3 * size / K;
        if let Some(page) = self.pages.last_mut() {
            let _ = writeln!(
                page,
                "BT /F{} {size:.2} Tf {color} rg {:.2} {:.2} Td ({}) Tj ET",
                font as u8,
                x * K,
                (HEIGHT - baseline) * K,
                escaped(text)
            );
        }
    }

    fn line(&mut self, height: f64, font: Font, size: f64, text: &str) {
        self.text(MARGIN + MARGIN / 10.0, height, font, size, BLACK, text);
        self.y += height;
    }

    /// Satu baris tabel: sel berkotak selebar sama.
    fn row(
        &mut self,
        cells: &[String],
        height: f64,
        font: Font,
        fill: &str,
        color: &str,
        max: usize,
    ) {
        let width = (WIDTH - 2.0 * MARGIN) / cells.len() as f64;
        for (i, cell) in cells.iter().enumerate() {
            let x = MARGIN + width * i as f64;
            if let Some(page) = self.pages.last_mut() {
                let _ = writeln!(
                    page,
                    "{fill} rg {:.2} {:.2} {:.2} {:.2} re B",
                    x * K,
                    (HEIGHT - self.y) * K,
                    width * K,
                    -height * K
                );
            }
            let shown: String = cell.chars().take(max).collect();
            self.text(x + MARGIN / 10.0, height, font, 7.0, color, &shown);
        }
        self.y += height;
    }

    /// Kaki halaman fpdf2 jatuh di halaman baru (melewati batas pindah halaman).
    fn footer(&mut self, text: &str) {
        self.page();
        let units: u32 = text
            .chars()
            .map(|c| {
                let at = (c as usize).wrapping_sub(32);
                u32::from(WIDTHS.get(at).copied().unwrap_or(556))
            })
            .sum();
        let wide = f64::from(units) * 7.0 / 1000.0 / K;
        let x = MARGIN + (WIDTH - 2.0 * MARGIN - wide) / 2.0;
        self.text(x, 5.0, Font::Italic, 7.0, BLACK, text);
    }

    /// Susun objek PDF, tabel xref, dan trailer.
    fn finish(self) -> String {
        let count = self.pages.len();
        let kids: Vec<String> = (0..count).map(|i| format!("{} 0 R", 6 + 2 * i)).collect();
        let mut objects = vec![
            "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
            format!(
                "<< /Type /Pages /Count {count} /Kids [{}] /MediaBox [0 0 {:.2} {:.2}] >>",
                kids.join(" "),
                WIDTH * K,
                HEIGHT * K
            ),
        ];
        for name in ["Helvetica-Bold", "Helvetica", "Helvetica-Oblique"] {
            objects.push(format!(
                "<< /Type /Font /Subtype /Type1 /BaseFont /{name} /Encoding /WinAnsiEncoding >>"
            ));
        }
        for (i, page) in self.pages.iter().enumerate() {
            objects.push(format!(
                "<< /Type /Page /Parent 2 0 R /Contents {} 0 R /Resources \
                 << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> >>",
                7 + 2 * i
            ));
            objects.push(format!(
                "<< /Length {} >>\nstream\n{page}endstream",
                page.len()
            ));
        }
        let mut out = String::from("%PDF-1.4\n");
        let mut offsets = Vec::new();
        for (i, object) in objects.iter().enumerate() {
            offsets.push(out.len());
            let _ = write!(out, "{} 0 obj\n{object}\nendobj\n", i + 1);
        }
        let start = out.len();
        let size = objects.len() + 1;
        let _ = write!(out, "xref\n0 {size}\n0000000000 65535 f \n");
        for offset in offsets {
            let _ = writeln!(out, "{offset:010} 00000 n ");
        }
        let _ = write!(
            out,
            "trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{start}\n%%EOF\n"
        );
        out
    }
}

/// Semua teks harus sudah lolos `printable`.
pub fn table(
    brand: &str,
    title: &str,
    subtitle: &str,
    header: &[String],
    lines: &[Vec<String>],
    footer: &str,
) -> String {
    let mut doc = Doc {
        pages: Vec::new(),
        y: 0.0,
    };
    doc.page();
    doc.line(8.0, Font::Bold, 14.0, brand);
    doc.line(5.0, Font::Regular, 10.0, title);
    doc.line(4.0, Font::Italic, 8.0, subtitle);
    doc.y += 3.0;
    doc.row(header, 6.0, Font::Bold, HEADER, WHITE, 30);
    for (i, line) in lines.iter().enumerate() {
        if doc.y > HEIGHT - 20.0 {
            doc.page();
            doc.row(header, 6.0, Font::Bold, HEADER, WHITE, 30);
        }
        let fill = if i % 2 == 1 { STRIPE } else { WHITE };
        doc.row(line, 5.0, Font::Regular, fill, BLACK, 40);
    }
    doc.footer(footer);
    doc.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offsets_point_at_objects() {
        let header = ["A".to_string()];
        let lines = vec![vec!["(é)".to_string()]; 40];
        let pdf = table("Brand", "Judul", "Sub", &header, &lines, "Kaki");
        assert!(pdf.is_ascii() && pdf.contains("\\(\\351\\)"));
        assert!(pdf.contains("/Count 3"));
        let xref = pdf.split("xref\n").nth(1).unwrap();
        for (i, row) in xref
            .lines()
            .skip(2)
            .take_while(|l| l.ends_with("n "))
            .enumerate()
        {
            let at: usize = row[..10].parse().unwrap();
            assert!(pdf[at..].starts_with(&format!("{} 0 obj", i + 1)));
        }
    }
}
