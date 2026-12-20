//! The page of a recovery sheet to print (`docs/STAGE4_FRONTENDS.md`,
//! printing).
//!
//! A page of HTML that a browser prints as it is: the QR code drawn in SVG
//! at a fixed size in millimetres, the code in groups, what the sheet is
//! for and how it is kept. It holds the sheet, so it is a secret: the
//! window says so before it is saved, and the page says so again. It loads
//! nothing: no script, no font, no image and no address of anything
//! outside it.

use core::fmt::Write as _;

use monolith_ui_kit::qr::{QrError, QrMatrix};
use monolith_ui_model::present;
use zeroize::Zeroizing;

/// The side of a module of the QR code of a sheet on paper, in tenths of a
/// millimetre: 0.8 mm (`docs/STAGE4_FRONTENDS.md`, sizes on paper).
pub const SHEET_MODULE_TENTHS_MM: usize = 8;

/// The quiet zone around a code, in modules, as the QR standard asks.
pub const QUIET_ZONE: usize = 4;

/// What the page says of itself. When a sheet is destroyed and when it is
/// kept follows `docs/STAGE4_1_RECOVERY.md` section 4.6.
const WARNINGS: [&str; 7] = [
    "Secret. This is not your card: never send it or show it to anyone.",
    "Anyone who has this sheet and a backup of your profile can take over this identity.",
    "Keep it away from the device that runs Monolith. Do not photograph it, and do not keep it \
     in a file, a message or a folder copied to the cloud.",
    "A recovery needs this sheet and a backup of your profile.",
    "Once this sheet is used to move to new keys or to recover this identity, it never works \
     again: destroy it then, since with an old backup it could still be used to pass for you.",
    "After a recovery made with another sheet, keep this one until Monolith says that older \
     sheets can be destroyed.",
    "Once this page is printed, delete its file and empty the trash. The print queue may keep a \
     copy for a while.",
];

/// Text made safe to put in HTML.
fn escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// A length in tenths of a millimetre, as CSS millimetres.
fn millimetres(tenths: usize) -> String {
    format!("{}.{}mm", tenths / 10, tenths % 10)
}

/// The QR code of `matrix` in SVG, a module `module_tenths` tenths of a
/// millimetre on a side, with its quiet zone: black on white, one path of
/// the dark runs of each row.
pub fn svg(matrix: &QrMatrix, module_tenths: usize) -> Zeroizing<String> {
    let total = matrix.size().saturating_add(QUIET_ZONE.saturating_mul(2));
    let side = millimetres(total.saturating_mul(module_tenths));
    let mut out = Zeroizing::new(String::with_capacity(
        matrix
            .size()
            .saturating_mul(matrix.size())
            .saturating_mul(4),
    ));
    let _ = write!(
        out,
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{side}\" height=\"{side}\" \
         viewBox=\"0 0 {total} {total}\" shape-rendering=\"crispEdges\" role=\"img\" \
         aria-label=\"QR code of the recovery sheet\">\
         <rect width=\"{total}\" height=\"{total}\" fill=\"#ffffff\"/><path fill=\"#000000\" d=\""
    );
    for y in 0..matrix.size() {
        let mut run: Option<usize> = None;
        for x in 0..=matrix.size() {
            match (matrix.is_dark(x, y), run) {
                (true, None) => run = Some(x),
                (false, Some(start)) => {
                    run = None;
                    let _ = write!(
                        out,
                        "M{} {}h{}v1h-{}z",
                        start.saturating_add(QUIET_ZONE),
                        y.saturating_add(QUIET_ZONE),
                        x.saturating_sub(start),
                        x.saturating_sub(start)
                    );
                }
                _ => {}
            }
        }
    }
    out.push_str("\"/></svg>");
    out
}

/// The page of the sheet whose QR form is `qr` and typed form `code`,
/// number `number`, of the identity named `name` with the compact
/// fingerprint `fingerprint`.
pub fn sheet_page(
    qr: &[u8],
    code: &str,
    number: u64,
    name: &str,
    fingerprint: &str,
) -> Result<Zeroizing<String>, QrError> {
    let matrix = QrMatrix::encode_bytes(qr)?;
    let code = present::code_lines(code);
    let mut page = Zeroizing::new(String::with_capacity(64 * 1024));
    page.push_str(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"referrer\" content=\"no-referrer\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; \
         style-src 'unsafe-inline'\">\n\
         <title>Monolith recovery sheet</title>\n<style>\n\
         @page { size: A4; margin: 20mm; }\n\
         body { font-family: sans-serif; color: #000000; background: #ffffff; \
         font-size: 11pt; }\n\
         h1 { font-size: 16pt; margin: 0 0 4mm 0; }\n\
         .secret { font-weight: bold; border: 0.5mm solid #000000; padding: 2mm; }\n\
         table { border-collapse: collapse; margin: 4mm 0; }\n\
         td { padding: 1mm 4mm 1mm 0; vertical-align: top; }\n\
         .qr { margin: 4mm 0; }\n\
         .code { font-family: monospace; font-size: 15pt; line-height: 1.7; \
         white-space: pre; letter-spacing: 0.08em; border: 0.3mm solid #000000; \
         padding: 3mm; display: inline-block; }\n\
         li { margin: 1.5mm 0; }\n\
         </style>\n</head>\n<body>\n<h1>Monolith recovery sheet</h1>\n",
    );
    let _ = write!(
        page,
        "<p class=\"secret\">{}</p>\n<table>\n\
         <tr><td>Identity</td><td>{}</td></tr>\n\
         <tr><td>Fingerprint</td><td>{}</td></tr>\n\
         <tr><td>Sheet</td><td>Number {number}</td></tr>\n</table>\n<div class=\"qr\">",
        escaped(WARNINGS[0]),
        escaped(name),
        escaped(fingerprint)
    );
    page.push_str(&svg(&matrix, SHEET_MODULE_TENTHS_MM));
    page.push_str("</div>\n<p>Recovery code</p>\n<div class=\"code\">");
    page.push_str(&code);
    page.push_str("</div>\n<ul>\n");
    for line in WARNINGS.iter().skip(1) {
        let _ = writeln!(page, "<li>{}</li>", escaped(line));
    }
    page.push_str("</ul>\n</body>\n</html>\n");
    Ok(page)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn a_name_cannot_add_markup_to_the_page() {
        let page = sheet_page(&[1; 109], "ABCD", 1, "<script>x</script>\"'&", "AAAA BBBB").unwrap();
        assert!(!page.contains("<script"));
        assert!(page.contains("&lt;script&gt;x&lt;/script&gt;&quot;&#39;&amp;"));
    }

    #[test]
    fn the_page_says_when_the_sheet_is_destroyed_and_when_it_is_kept() {
        let page = sheet_page(&[4; 109], "ABCD", 2, "Personal", "AAAA").unwrap();
        for line in WARNINGS {
            assert!(page.contains(&escaped(line)), "{line}");
        }
        assert!(page.contains("it never works again: destroy it then"));
        assert!(page.contains("keep this one until Monolith says that older sheets can be"));
    }

    #[test]
    fn the_page_loads_nothing() {
        let page = sheet_page(&[2; 109], "ABCD", 1, "Alice", "AAAA").unwrap();
        for word in [
            "<script", "<img", "<link", "url(", "src=", "href=", "@import",
        ] {
            assert!(!page.contains(word), "{word}");
        }
        // The only address is the name of the SVG namespace.
        assert_eq!(page.matches("http").count(), 2);
        assert!(page.contains("http-equiv"));
        assert!(page.contains("xmlns=\"http://www.w3.org/2000/svg\""));
    }

    #[test]
    fn a_sheet_is_42_4_mm_on_a_side_with_its_quiet_zone() {
        let matrix = QrMatrix::encode_bytes(&[3; 109]).unwrap();
        // 109 bytes take version 7 at level M (`PROTOCOL.md` section 19.1).
        assert_eq!(matrix.version(), 7);
        assert_eq!(matrix.size(), 45);
        let svg = svg(&matrix, SHEET_MODULE_TENTHS_MM);
        assert!(svg.contains("width=\"42.4mm\" height=\"42.4mm\""));
        assert!(svg.contains("viewBox=\"0 0 53 53\""));
    }
}
