//! Writes the material of the checks of the QR codes with phones
//! (`docs/STAGE4_FRONTENDS.md` section 17) into a folder: the page to
//! print of a synthetic recovery sheet, as the client saves it; the same
//! code at the larger size to try if the first is not read; a page of the
//! synthetic cards at the proposed sizes and at the larger ones; and what
//! each code must read as. Every value is made up, as the fixtures of
//! `monolith-ui` are: no identity, card or sheet of anyone. Before it
//! ends, it reads every code of the files it wrote back with a decoder
//! written apart from the encoder (`rqrr`).
//! `cargo run -p monolith-desktop --example qr_material -- <folder>`

#![allow(
    clippy::expect_used,
    clippy::print_stdout,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use core::fmt::Write as _;
use std::path::PathBuf;

use monolith_desktop::print::{QUIET_ZONE, SHEET_MODULE_TENTHS_MM, sheet_page, svg};
use monolith_ui_kit::qr::QrMatrix;

/// The QR form of the synthetic sheet of the fixtures of `monolith-ui`:
/// 109 bytes in the layout of `PROTOCOL.md` section 19.1 that are no sheet.
fn sheet_qr() -> Vec<u8> {
    let mut bytes = vec![0x01];
    bytes.extend([0x5A; 32]);
    bytes.extend(1_u64.to_be_bytes());
    bytes.extend((0..32).map(|n: u8| n.wrapping_mul(37)));
    bytes.extend((0..32).map(|n: u8| n.wrapping_mul(91).wrapping_add(7)));
    bytes.extend([0xC3, 0x5E, 0x10, 0x9B]);
    bytes
}

/// Its typed form.
const SHEET_CODE: &str = "KQ7MZ4RT2WPLXNEB6D3HVC5JAYSG7UFKQ2MZ4RTWPLXNE6BD3HVCJ5AYSG";

/// The synthetic cards of the fixtures: 242 characters, and 268 with a
/// capability.
const CARD: &str = "MONOLITH1:OAQNCFVWUUCXTCEV76YHZUU2PG3NEJNEEHL56OFTLXUNJZDIMOOALKWQ2H5XRYHP5E7ZLWJ3IL5TXMANR22JPT3IFSQVZ5Y32D7IW22U4I6I7WWKOAGSAZGVBRHBJAARYVPQO3RSNT5RGLLLVVDQVZSG2R2ZQA6B44WGKZY4IPEJRZD4PRLBQYEXPSXEZBBX5CS4C6M334BSAOJJPHHJZYC25RZ43FKSSUFQ7EMO";
const INVITATION_CARD: &str = "MONOLITH1:NLL7DS2TUEVZ5AT7ZNQKIA5OINBGWRTKIAP6XRH2QA6ZJXET7JHMJRQQL5SXZAKBXX54JHEPDRKQNHHM23TLZJLAOPNSYSOB5AJMDM4KHQJF3YTGSUXKBRL2TTME2RIF3ONUMWYZD5KLLOCZQARRV4PZG7I36TDYMXNUIMBPGUST6YXQVBPF7QHQB6P3EXCXWPK5XOFK3QEBUYHO4UCLJ473CBQ3DK6SFYLD6B464QD7YQHBIDL3MQCLVS74SAI4DO";

/// The side of `matrix` with its quiet zone at `tenths` of a millimetre a
/// module, in millimetres.
fn side(matrix: &QrMatrix, tenths: usize) -> String {
    let total = (matrix.size() + 2 * QUIET_ZONE) * tenths;
    format!("{}.{} mm", total / 10, total % 10)
}

/// A page of codes, each with what it is and the side it must measure.
fn page(title: &str, codes: &[(&str, &QrMatrix, usize)]) -> String {
    let mut page = format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; \
         style-src 'unsafe-inline'\">\n<title>{title}</title>\n<style>\n\
         @page {{ size: A4; margin: 15mm; }}\n\
         body {{ font-family: sans-serif; color: #000000; background: #ffffff; }}\n\
         .code {{ display: inline-block; margin: 0 8mm 8mm 0; vertical-align: top; }}\n\
         </style>\n</head>\n<body>\n<h1>{title}</h1>\n\
         <p>Synthetic test material: no identity, card or sheet of anyone. Print at 100 %, \
         without fitting to the page, and measure each code with its white border.</p>\n"
    );
    for (label, matrix, tenths) in codes {
        let _ = writeln!(
            page,
            "<div class=\"code\"><p>{label}<br>version {}, {}.{} mm a module, side {}</p>{}</div>",
            matrix.version(),
            tenths / 10,
            tenths % 10,
            side(matrix, *tenths),
            svg(matrix, *tenths).replace(
                "QR code of the recovery sheet",
                &format!("QR code: {label}")
            )
        );
    }
    page.push_str("</body>\n</html>\n");
    page
}

/// Every code of a page written above, read back from its SVG: its
/// version and what it holds, in the order of the page.
fn read_back(page: &str) -> Vec<(usize, Vec<u8>)> {
    let mut codes = Vec::new();
    for svg in page.split("<svg").skip(1) {
        let view = svg.split("viewBox=\"0 0 ").nth(1).expect("a view box");
        let total: usize = view
            .split(' ')
            .next()
            .and_then(|total| total.parse().ok())
            .expect("a size");
        let path = svg
            .split("<path fill=\"#000000\" d=\"")
            .nth(1)
            .expect("a path");
        let path = &path[..path.find('"').expect("the end of the path")];
        // Each run is `M x y h w v1 h-w z`.
        let runs: Vec<(usize, usize, usize)> = path
            .split('z')
            .filter(|run| !run.is_empty())
            .map(|run| {
                let run = run.strip_prefix('M').expect("a move");
                let (x, rest) = run.split_once(' ').expect("x");
                let (y, rest) = rest.split_once('h').expect("y");
                let (w, back) = rest.split_once("v1h-").expect("w");
                assert_eq!(w, back, "a run of one row");
                (
                    x.parse().expect("x"),
                    y.parse().expect("y"),
                    w.parse().expect("w"),
                )
            })
            .collect();
        let pixels = 6;
        let side = total * pixels;
        let mut image = rqrr::PreparedImage::prepare_from_greyscale(side, side, |x, y| {
            let (x, y) = (x / pixels, y / pixels);
            let dark = runs
                .iter()
                .any(|&(rx, ry, w)| ry == y && (rx..rx + w).contains(&x));
            if dark { 0 } else { 255 }
        });
        let grids = image.detect_grids();
        assert_eq!(grids.len(), 1, "one code in each picture");
        for grid in grids {
            let mut bytes = Vec::new();
            let meta = grid.decode_to(&mut bytes).expect("a code that reads");
            assert_eq!(meta.ecc_level, 0, "level M");
            codes.push((meta.version.0, bytes));
        }
    }
    codes
}

fn main() {
    let dir = PathBuf::from(std::env::args().nth(1).expect("the folder to write"));
    std::fs::create_dir_all(&dir).expect("make the folder");
    let qr = sheet_qr();
    let sheet = QrMatrix::encode_bytes(&qr).expect("the sheet");
    let card = QrMatrix::encode(CARD).expect("the card");
    let invitation = QrMatrix::encode(INVITATION_CARD).expect("the invitation card");

    let printed = sheet_page(
        &qr,
        SHEET_CODE,
        1,
        "Test identity",
        "TEST 2345 6789 ABCD EFGH",
    )
    .expect("the page");
    std::fs::write(dir.join("sheet-page.html"), printed.as_bytes()).expect("write the page");
    std::fs::write(
        dir.join("sheet-larger.html"),
        page(
            "Synthetic recovery sheet, larger",
            &[("Recovery sheet, 109 bytes", &sheet, 10)],
        ),
    )
    .expect("write the larger sheet");
    std::fs::write(
        dir.join("cards.html"),
        page(
            "Synthetic cards",
            &[
                ("Card, 242 characters", &card, 6),
                ("Card with a capability, 268 characters", &invitation, 6),
                ("Card, 242 characters, larger", &card, 8),
                (
                    "Card with a capability, 268 characters, larger",
                    &invitation,
                    8,
                ),
            ],
        ),
    )
    .expect("write the cards");

    // Every code written, read back from the files.
    let read =
        |file: &str| read_back(&std::fs::read_to_string(dir.join(file)).expect("read a file back"));
    assert_eq!(read("sheet-page.html"), [(7, qr.clone())]);
    assert_eq!(read("sheet-larger.html"), [(7, qr.clone())]);
    let card_read = (9, CARD.as_bytes().to_vec());
    let invitation_read = (10, INVITATION_CARD.as_bytes().to_vec());
    assert_eq!(
        read("cards.html"),
        [
            card_read.clone(),
            invitation_read.clone(),
            card_read,
            invitation_read
        ]
    );

    let mut hex = String::with_capacity(qr.len() * 2);
    for byte in &qr {
        let _ = write!(hex, "{byte:02x}");
    }
    let expected = format!(
        "What each code must read as (synthetic values).\n\n\
         sheet-page.html: the recovery sheet, version {}, {} at {}.{} mm a module.\n\
         sheet-larger.html: the same code, {} at 1.0 mm a module.\n\
         Its 109 bytes, in hexadecimal (a phone shows binary content as unreadable\n\
         text or as hexadecimal; either is a read):\n{hex}\n\
         Its typed code, which the page shows in groups:\n{SHEET_CODE}\n\n\
         cards.html: the card, version {}, {} at 0.6 mm and {} at 0.8 mm:\n{CARD}\n\
         The card with a capability, version {}, {} at 0.6 mm and {} at 0.8 mm:\n\
         {INVITATION_CARD}\n",
        sheet.version(),
        side(&sheet, SHEET_MODULE_TENTHS_MM),
        SHEET_MODULE_TENTHS_MM / 10,
        SHEET_MODULE_TENTHS_MM % 10,
        side(&sheet, 10),
        card.version(),
        side(&card, 6),
        side(&card, 8),
        invitation.version(),
        side(&invitation, 6),
        side(&invitation, 8),
    );
    std::fs::write(dir.join("expected.txt"), expected).expect("write what is expected");
    println!(
        "written to {}, and every code read back as expected",
        dir.display()
    );
}
