//! The QR codes the window draws, read back from its pixels by a decoder
//! written apart from the encoder (`rqrr`): the card without and with an
//! invitation, and the recovery sheet, in both themes, at one and two
//! pixels a point. What is read must be what was encoded, byte for byte,
//! which a code drawn without its quiet zone, with too little contrast,
//! blurred between pixels or cut by the dialog would not give.
//!
//! The material is synthetic (`fixtures`): no real card or sheet.

#![cfg(feature = "fixtures")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use egui::{Context, Vec2};
use monolith_ui::fixtures::{
    INVITATION_CARD, OWN_CARD, SYNTHETIC_CODE, fixture, synthetic_sheet_qr,
};
use monolith_ui_kit::{Theme, fonts, theme};
use monolith_ui_snapshot::{Image, Options, render};

/// The window in fixture `name`, at `scale` pixels a point.
fn screen(name: &str, theme_of: &Theme, scale: f32) -> Image {
    let mut app = fixture(name).unwrap();
    let ctx = Context::default();
    fonts::install(&ctx, &[]);
    theme::install(&ctx, theme_of.clone().with_reduced_motion(true));
    let options = Options {
        size: Vec2::new(1180.0, 760.0),
        pixels_per_point: scale,
        background: theme_of.color.bg_app,
        ..Options::default()
    };
    render(&ctx, &options, |ctx| monolith_ui::show(ctx, &mut app))
}

/// Every QR code found in `image`, with its version, as bytes.
fn read(image: &Image) -> Vec<(usize, Vec<u8>)> {
    let mut prepared =
        rqrr::PreparedImage::prepare_from_greyscale(image.width, image.height, |x, y| {
            let at = (y * image.width + x) * 4;
            let [r, g, b] = [image.rgba[at], image.rgba[at + 1], image.rgba[at + 2]];
            // Rec. 601 luma.
            u8::try_from((u32::from(r) * 299 + u32::from(g) * 587 + u32::from(b) * 114) / 1000)
                .unwrap()
        });
    prepared
        .detect_grids()
        .into_iter()
        .map(|grid| {
            let mut bytes = Vec::new();
            let meta = grid
                .decode_to(&mut bytes)
                .expect("a code that does not read");
            (meta.version.0, bytes)
        })
        .collect()
}

fn themes() -> [(&'static str, Theme); 2] {
    [("light", Theme::light()), ("dark", Theme::dark())]
}

#[test]
fn the_card_is_read_back_from_the_screen_as_it_was_encoded() {
    assert_eq!(OWN_CARD.len(), 242);
    for (shade, theme_of) in themes() {
        for scale in [1.0, 2.0] {
            let found = read(&screen("dialog-own-card", &theme_of, scale));
            assert_eq!(found.len(), 1, "{shade} at {scale}");
            let (version, bytes) = &found[0];
            assert_eq!(bytes.as_slice(), OWN_CARD.as_bytes(), "{shade} at {scale}");
            // Alphanumeric mode at level M: version 9 or 10 (STAGE4_FRONTENDS.md).
            assert!(matches!(version, 9 | 10), "version {version}");
        }
    }
}

#[test]
fn a_card_with_an_invitation_is_read_back_from_the_screen() {
    assert_eq!(INVITATION_CARD.len(), 268);
    for (shade, theme_of) in themes() {
        for scale in [1.0, 2.0] {
            let found = read(&screen("invitation-created", &theme_of, scale));
            assert_eq!(found.len(), 1, "{shade} at {scale}");
            let (version, bytes) = &found[0];
            assert_eq!(
                bytes.as_slice(),
                INVITATION_CARD.as_bytes(),
                "{shade} at {scale}"
            );
            assert!(matches!(version, 9 | 10), "version {version}");
        }
    }
}

#[test]
fn the_recovery_sheet_is_read_back_from_the_screen_as_its_109_bytes() {
    let qr = synthetic_sheet_qr();
    assert_eq!(qr.len(), 109);
    assert_eq!(SYNTHETIC_CODE.len(), 58);
    for (shade, theme_of) in themes() {
        for scale in [1.0, 2.0] {
            let found = read(&screen("sheet-show", &theme_of, scale));
            assert_eq!(found.len(), 1, "{shade} at {scale}");
            let (version, bytes) = &found[0];
            assert_eq!(bytes, &qr, "{shade} at {scale}");
            // Byte mode at level M (PROTOCOL.md section 19.1).
            assert_eq!(*version, 7);
        }
    }
}

#[test]
fn no_screen_but_the_sheet_shows_its_qr_code() {
    // The sheet is drawn only once the user asked to see it.
    for name in [
        "sheet-explain",
        "sheet-check",
        "sheet-decline",
        "finish-progress",
    ] {
        let found = read(&screen(name, &Theme::light(), 1.0));
        assert!(found.is_empty(), "{name}");
    }
}
