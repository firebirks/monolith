//! The QR codes of a real card, a real card with an invitation and a real
//! recovery sheet, made by the runtime on the mock Tor network and asked
//! through the bridge, encoded as the window and the printed page encode
//! them and read back by a decoder written apart from the encoder
//! (`rqrr`): what is read must be what was encoded, byte for byte, in the
//! version and level the protocol names. The sheets and cards are of a
//! session that writes nothing, made for the test.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use monolith_desktop::bridge::{Bridge, Setup};
use monolith_desktop::print;
use monolith_runtime::Messenger;
use monolith_tor::MockNetwork;
use monolith_ui_kit::qr::QrMatrix;
use monolith_ui_model::{Command, CommandId, Outcome, SheetView, UiIdentityId, Update};

const PATIENCE: Duration = Duration::from_secs(60);

/// A session that writes nothing, with one identity.
struct Session {
    bridge: Bridge,
    next: u64,
    identity: UiIdentityId,
}

impl Session {
    fn start() -> Self {
        let network = MockNetwork::new();
        let bridge = Bridge::start(
            Setup {
                data_dir: None,
                backend: Box::new(move || network.backend()),
                shutdown_deadline: Duration::from_secs(2),
                close_wait: Duration::from_secs(10),
            },
            Arc::new(|| {}),
        )
        .unwrap();
        let mut session = Self {
            bridge,
            next: 0,
            identity: UiIdentityId::from_bytes([0; 16]),
        };
        assert!(matches!(session.update(), Update::Started { .. }));
        assert!(matches!(
            session.ask(Command::StartWithoutSaving),
            Outcome::ProfileOpen { .. }
        ));
        session.identity = match session.ask(Command::CreateIdentity {
            name: Some("Test".to_owned()),
        }) {
            Outcome::IdentityCreated(identity) => identity,
            other => panic!("{other:?}"),
        };
        session
    }

    fn update(&mut self) -> Update {
        let deadline = Instant::now() + PATIENCE;
        loop {
            match self.bridge.try_update() {
                Some(Update::Event(_)) => {}
                Some(update) => return update,
                None => {
                    assert!(Instant::now() < deadline, "no update came");
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
        }
    }

    fn ask(&mut self, command: Command) -> Outcome {
        self.next += 1;
        let id = CommandId::new(self.next);
        self.bridge.send(id, command);
        match self.update() {
            Update::Done { command, outcome } => {
                assert_eq!(command, id);
                outcome
            }
            other => panic!("not an answer: {other:?}"),
        }
    }

    /// The card the window shares: with an invitation.
    fn card(&mut self) -> String {
        match self.ask(Command::OwnCard(self.identity)) {
            Outcome::Card(card) => card.as_str().to_owned(),
            other => panic!("{other:?}"),
        }
    }

    fn invitation_card(&mut self) -> String {
        match self.ask(Command::CreateInvitation {
            identity: self.identity,
            label: None,
        }) {
            Outcome::InvitationCreated { card, .. } => card.as_str().to_owned(),
            other => panic!("{other:?}"),
        }
    }

    fn sheet(&mut self) -> SheetView {
        match self.ask(Command::ShowSheet(self.identity)) {
            Outcome::Sheet(sheet) => sheet,
            other => panic!("{other:?}"),
        }
    }
}

/// A grey image of a code of `total` modules a side, `pixels` pixels a
/// module, dark where `dark` says: black on white.
fn raster(
    total: usize,
    pixels: usize,
    dark: impl Fn(usize, usize) -> bool,
) -> Vec<(usize, Vec<u8>)> {
    let side = total * pixels;
    let mut image = rqrr::PreparedImage::prepare_from_greyscale(side, side, |x, y| {
        if dark(x / pixels, y / pixels) { 0 } else { 255 }
    });
    image
        .detect_grids()
        .into_iter()
        .map(|grid| {
            let mut bytes = Vec::new();
            let meta = grid
                .decode_to(&mut bytes)
                .expect("a code that does not read");
            assert_eq!(meta.ecc_level, 0, "level M");
            (meta.version.0, bytes)
        })
        .collect()
}

/// `matrix` read back, with its quiet zone, at `pixels` pixels a module.
fn read(matrix: &QrMatrix, pixels: usize) -> Vec<(usize, Vec<u8>)> {
    let quiet = print::QUIET_ZONE;
    raster(matrix.size() + 2 * quiet, pixels, |x, y| {
        x >= quiet && y >= quiet && matrix.is_dark(x - quiet, y - quiet)
    })
}

/// The card of a new identity without an invitation, as the runtime
/// gives it: the window shares its card with one (`SHARED_CARD_LABEL`).
fn plain_card() -> String {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let network = MockNetwork::new();
        let messenger = Messenger::ephemeral(network.backend());
        let identity = messenger.create_identity(None).await.unwrap();
        let card = messenger.own_card(&identity).unwrap();
        messenger.shutdown(Duration::from_secs(2)).await;
        card
    })
}

#[test]
fn a_card_is_read_back_from_its_qr_code_in_version_9_or_10() {
    let card = plain_card();
    assert!(card.starts_with("MONOLITH1:"));
    assert_eq!(card.len(), 242);
    let matrix = QrMatrix::encode(&card).unwrap();
    assert!(
        matches!(matrix.version(), 9 | 10),
        "version {}",
        matrix.version()
    );
    for pixels in [3, 4, 8] {
        assert_eq!(
            read(&matrix, pixels),
            [(matrix.version(), card.as_bytes().to_vec())]
        );
    }
}

#[test]
fn a_card_with_an_invitation_is_read_back_from_its_qr_code() {
    let mut session = Session::start();
    // An invitation made, and the card the window shares.
    for card in [session.invitation_card(), session.card()] {
        assert_eq!(card.len(), 268);
        let matrix = QrMatrix::encode(&card).unwrap();
        assert!(
            matches!(matrix.version(), 9 | 10),
            "version {}",
            matrix.version()
        );
        assert_eq!(
            read(&matrix, 4),
            [(matrix.version(), card.as_bytes().to_vec())]
        );
    }
}

#[test]
fn a_recovery_sheet_is_read_back_as_its_109_bytes_in_version_7() {
    let mut session = Session::start();
    let sheet = session.sheet();
    assert_eq!(sheet.qr.len(), 109);
    assert_eq!(sheet.code.len(), 58);
    assert_eq!(sheet.number, 1);
    let matrix = QrMatrix::encode_bytes(&sheet.qr).unwrap();
    assert_eq!((matrix.version(), matrix.size()), (7, 45));
    for pixels in [3, 4, 8] {
        assert_eq!(read(&matrix, pixels), [(7, sheet.qr.to_vec())]);
    }
    // The card and the sheet are never one for the other.
    let card = session.card();
    assert!(!card.contains(sheet.code.as_str()));
}

/// The dark modules of the SVG of a printed page: its size in modules and
/// the runs of its path, `M x y h w v1 h-w z` each.
fn modules_of(page: &str) -> (usize, Vec<(usize, usize, usize)>) {
    let svg = &page[page.find("<svg").unwrap()..];
    let view = svg.split("viewBox=\"0 0 ").nth(1).unwrap();
    let total: usize = view.split(' ').next().unwrap().parse().unwrap();
    let path = svg.split("<path fill=\"#000000\" d=\"").nth(1).unwrap();
    let path = &path[..path.find('"').unwrap()];
    let runs = path
        .split('z')
        .filter(|run| !run.is_empty())
        .map(|run| {
            let run = run.strip_prefix('M').unwrap();
            let (x, rest) = run.split_once(' ').unwrap();
            let (y, rest) = rest.split_once('h').unwrap();
            let (w, rest) = rest.split_once("v1h-").unwrap();
            assert_eq!(w, rest);
            (x.parse().unwrap(), y.parse().unwrap(), w.parse().unwrap())
        })
        .collect();
    (total, runs)
}

#[test]
fn the_printed_page_of_a_sheet_reads_back_as_its_109_bytes_at_42_4_mm() {
    let mut session = Session::start();
    let sheet = session.sheet();
    let page = print::sheet_page(&sheet.qr, &sheet.code, sheet.number, "Test", "AAAA").unwrap();
    // 45 modules and a quiet zone of 4 on each side, at 0.8 mm: 42.4 mm,
    // black on white, without smoothing between modules.
    assert!(page.contains("width=\"42.4mm\" height=\"42.4mm\""));
    assert!(page.contains("shape-rendering=\"crispEdges\""));
    assert!(page.contains("<rect width=\"53\" height=\"53\" fill=\"#ffffff\"/>"));
    let (total, runs) = modules_of(&page);
    assert_eq!(total, 53);
    for (x, y, w) in &runs {
        // Nothing is drawn in the quiet zone.
        assert!(
            *x >= 4 && *y >= 4 && x + w <= 49 && *y < 49,
            "({x}, {y}, {w})"
        );
    }
    let dark = |x: usize, y: usize| {
        runs.iter()
            .any(|&(rx, ry, w)| ry == y && (rx..rx + w).contains(&x))
    };
    assert_eq!(raster(total, 6, dark), [(7, sheet.qr.to_vec())]);
    // The code is on the page in groups of four.
    let first = &sheet.code[..4];
    assert!(page.contains(&format!("{first} ")), "{first}");
}
