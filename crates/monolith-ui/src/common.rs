//! What several screens share: how the state of Tor is said, what a
//! contact that has not accepted waits for, the seed of an avatar, and
//! the sentences of the model as lines to draw.

use monolith_ui_kit::line::Line;
use monolith_ui_kit::tor_status::TorState;
use monolith_ui_model::{Model, Prose, Span, TorCheck, TorIndicator, Waiting};

use crate::app::FixedTor;

/// `prose` as a line to draw, each of its names a name
/// (`DESIGN_QUESTIONS.md` P7-2).
pub(crate) fn line(prose: &Prose) -> Line {
    prose
        .spans()
        .iter()
        .fold(Line::default(), |line, span| match span {
            Span::Said(text) => line.and(text.as_str()),
            Span::Name(name) => line.name(name.as_str()),
        })
}

/// The state of Tor for a top bar, and its words. Each names Tor, so that
/// next to a contact's name it is not read as whether they are online.
pub(crate) fn tor_state(model: &Model) -> (TorState, &'static str) {
    match model.tor_indicator() {
        TorIndicator::Starting => (TorState::Starting, "Checking Tor"),
        TorIndicator::Connecting => (TorState::Connecting, "Connecting to Tor"),
        TorIndicator::Connected => (TorState::Connected, "Tor connected"),
        TorIndicator::Unavailable => (TorState::Unavailable, "Tor unavailable"),
    }
}

/// What to do when no Tor answers: start one, or point Monolith at the one
/// that runs, and where Tor comes from.
const START_TOR: &str = "Open Tor Browser, connect it and leave it open, or start the Tor \
                         service, then press Check again. If the Tor you run is not the one the \
                         connection settings name, choose it there and start Monolith again. \
                         Tor Browser comes from torproject.org.";

/// What Tor hides, and what it does not, in the Tor details.
pub(crate) const WHAT_TOR_HIDES: &str = "Tor hides your IP address from your contacts, and whom \
                                         you talk to from your network. It does not hide that \
                                         you use Tor, and whoever has your card can tell when \
                                         you are online.";

/// What the last check of Tor found, and what to do about it: the same
/// words in the Tor details and on the Tor page of the settings. With a
/// Tor the platform decides (`fixed`), what to do is said in its words.
pub(crate) fn tor_words(check: Option<&TorCheck>, fixed: Option<&FixedTor>) -> String {
    if let Some(fixed) = fixed {
        match check {
            Some(TorCheck::Connecting { .. }) => return fixed.connecting.clone(),
            Some(
                TorCheck::NotRunning
                | TorCheck::NoControl
                | TorCheck::SocksUnavailable
                | TorCheck::ControlUnavailable
                | TorCheck::AuthenticationFailed
                | TorCheck::ControlDenied,
            ) => return fixed.unavailable.clone(),
            None | Some(TorCheck::Ready { .. } | TorCheck::Refused | TorCheck::TooOld { .. }) => {}
        }
    }
    match check {
        None => "Tor has not been checked yet.".to_owned(),
        Some(TorCheck::Ready { version, .. }) => format!("Tor {version} is running."),
        Some(TorCheck::Connecting {
            progress: Some(percent),
        }) => format!("Tor is starting up ({percent}%)."),
        Some(TorCheck::Connecting { progress: None }) => "Tor is starting up.".to_owned(),
        Some(TorCheck::NotRunning) => format!(
            "Tor is not running, or not at the endpoints of the connection settings. {START_TOR}"
        ),
        Some(TorCheck::NoControl) => format!(
            "Monolith cannot reach the control port of Tor. Tor is not running, or its control \
             port is not at the endpoint of the connection settings. {START_TOR}"
        ),
        Some(TorCheck::SocksUnavailable) => "Monolith cannot use the SOCKS port of Tor. Tor \
                                             Browser opens it only once it is connected: press \
                                             Connect in Tor Browser and leave it open. \
                                             Otherwise, check the SOCKS endpoint in the \
                                             connection settings."
            .to_owned(),
        Some(TorCheck::ControlUnavailable) => "Monolith cannot reach the control port of Tor. \
                                               Check the control endpoint in the connection \
                                               settings."
            .to_owned(),
        Some(TorCheck::AuthenticationFailed) => "Tor refused Monolith access to its control \
                                                 port. Check the cookie file in the \
                                                 connection settings."
            .to_owned(),
        Some(TorCheck::ControlDenied) => "This account may not use the control port of Tor: \
                                          it cannot open its control socket or read its cookie \
                                          file. You can use Tor Browser instead: open and \
                                          connect it, choose it in the connection settings and \
                                          start Monolith again. To use the Tor service of \
                                          Debian or Ubuntu, an administrator can add this \
                                          account to the group debian-tor (sudo adduser \
                                          \"$USER\" debian-tor), then you log out and in again; \
                                          every program of this account then has full control \
                                          of that Tor."
            .to_owned(),
        Some(TorCheck::Refused) => "The filter in front of the control port of Tor does \
                                    not let Monolith in. On Tails, Monolith has to be \
                                    installed as /usr/bin/monolith-desktop and its profile in \
                                    /etc/onion-grater.d, as the README of the folder \
                                    integrations/tails of its source says; then press Check \
                                    again."
            .to_owned(),
        Some(TorCheck::TooOld { version }) => {
            format!("Tor {version} is too old. Install a newer version of Tor.")
        }
    }
}

/// What is said of a Tor that runs but is older than recommended.
pub(crate) fn tor_outdated(check: Option<&TorCheck>) -> Option<String> {
    match check {
        Some(TorCheck::Ready {
            version,
            outdated: true,
        }) => Some(format!(
            "Tor {version} is older than recommended. Update it when you can."
        )),
        _ => None,
    }
}

/// What a contact that has not accepted waits for, in a few words: the
/// same under its name in its conversation and in its details, and in the
/// list while the conversation has no message.
pub(crate) fn waiting_words(waiting: Waiting) -> &'static str {
    match waiting {
        Waiting::FirstMessage => "Request not sent yet",
        Waiting::Acceptance => "Waiting for them to accept your request",
        Waiting::TheirCard => "Waiting for them to add your card",
    }
}

/// The seed of the avatar of someone: their short fingerprint, which stays
/// the same for the same person in every record and on every screen.
pub(crate) fn seed(fingerprint: &str) -> &[u8] {
    fingerprint.as_bytes()
}
