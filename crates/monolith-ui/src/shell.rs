//! The window: which screen is shown, the layout of the main screen
//! (sidebar and content, or one of them in a narrow window), the global
//! notices, the dialogs and the toasts.

use egui::{Context, Key, KeyboardShortcut, Margin, Modifiers, Popup, TopBottomPanel};
use monolith_ui_kit::banner::{Banner, Tone};
use monolith_ui_kit::chrome::{self, ContentPanel, SidebarPanel};
use monolith_ui_kit::theme;
use monolith_ui_model::{Attention, Failure, Phase, Selection, SheetPurpose, words};

use crate::app::{App, SettingsPage, View};
use crate::{conversation, dialogs, onboarding, requests, settings, sidebar};

/// Draws the window for this frame.
pub fn show(ctx: &Context, app: &mut App) {
    app.pump_notices();
    for contact in app.model.take_forgotten() {
        conversation::forget(ctx, contact);
    }
    app.toast_area = None;
    match app.model.phase() {
        Phase::Ready => main(ctx, app),
        Phase::Starting | Phase::Welcome | Phase::Locked | Phase::Opening | Phase::Stopped => {
            onboarding::show(ctx, app);
        }
    }
    dialogs::show(ctx, app);
    // Under the bar and the notices of the view, so that both stay in
    // sight; over a dialog, clear of its title and its actions.
    let shown = match app.toast_area.take() {
        Some(area) => app.toasts.show_over(ctx, area),
        None => app.toasts.show(ctx),
    };
    if let Some(toast) = shown.action {
        app.toast_action(toast);
    }
}

fn main(ctx: &Context, app: &mut App) {
    shortcuts(ctx, app);
    if app.view != View::Settings(SettingsPage::Tor) {
        // "Saved" is said on the visit of the Tor page that saved.
        app.tor_saved = false;
    }
    storage_failed(ctx, app);
    if app.view == View::Main {
        identity_attention(ctx, app);
    }
    if let View::Settings(page) = app.view {
        settings::show(ctx, app, page);
        return;
    }
    let theme = theme::current(ctx);
    let narrow = ctx.screen_rect().width() < theme.size.narrow_below;
    let selected = app.model.selection();
    if narrow {
        if app.narrow_conversation && selected.is_some() {
            ContentPanel.show(ctx, |ui| content(ui, app));
        } else {
            app.narrow_conversation = false;
            ContentPanel.show(ctx, |ui| sidebar::show(ui, app, true));
        }
        return;
    }
    SidebarPanel::new("sidebar").show(ctx, |ui| sidebar::show(ui, app, false));
    ContentPanel.show(ctx, |ui| content(ui, app));
}

/// A store that failed, said once for the whole window: across its top, on
/// every view, until Monolith starts again.
fn storage_failed(ctx: &Context, app: &App) {
    if !app.model.storage_failed() {
        return;
    }
    let theme = theme::current(ctx);
    // Inset as the sidebar under it insets its cards.
    TopBottomPanel::top("storage-failed")
        .frame(chrome::surface_frame(ctx, Margin::from(theme.space.sm)))
        .show_separator_line(false)
        .show(ctx, |ui| {
            // The words of the failure, which nothing else says.
            Banner::new("storage-failed", Tone::Danger, Failure::Storage.message()).show(ui);
        });
}

/// What the identity shown asks of the user, across the top until it is
/// done: a recovery sheet to check, a recovery to finish
/// (`docs/IDENTITY_LIFECYCLE.md` sections 5 and 6.3), or that it ended.
fn identity_attention(ctx: &Context, app: &mut App) {
    let Some(identity) = app.model.current() else {
        return;
    };
    let Some(attention) = app.model.identity_attention(identity) else {
        return;
    };
    let (tone, title, text, action) = match attention {
        Attention::SheetWaiting => (
            Tone::Warning,
            "Recovery sheet not checked",
            "The recovery sheet of this identity is kept on this device until you check it: \
             whoever takes the device and its passphrase can take the identity. Write it down \
             and type it back.",
            Some("Show my sheet"),
        ),
        Attention::SheetElsewhere => (
            Tone::Info,
            "Recovery sheet not checked",
            "The recovery sheet of this identity has not been checked. This device no longer \
             holds it: type its code to check it.",
            Some("Type the code"),
        ),
        Attention::Restoring => (
            Tone::Warning,
            "Recovery not finished",
            "This identity was restored from a backup and still uses its keys. Finish its \
             recovery with your newest recovery sheet to move it to new keys.",
            Some("Finish recovery"),
        ),
        Attention::OwnConflict => (
            Tone::Danger,
            "This identity cannot be recovered",
            "A contact showed a second history of this identity. Make a new identity, and tell \
             your contacts in person or by phone.",
            Some("Details"),
        ),
        Attention::Ended => (
            Tone::Info,
            "This identity ended",
            "You ended this identity. It can no longer send or receive anything. What is here \
             stays readable.",
            None,
        ),
        Attention::Undone => (
            Tone::Danger,
            "Recovery undone",
            words::UNDONE,
            Some("Details"),
        ),
        Attention::Telling => (
            Tone::Warning,
            "Earlier contacts not told yet",
            words::NOT_TOLD_RISK,
            Some("Details"),
        ),
        Attention::BackupAsked => (
            Tone::Warning,
            "Save a new backup",
            words::BACKUP_ASKED_NOTICE,
            Some("Back up"),
        ),
        Attention::BackupPostponed => (
            Tone::Info,
            "No backup since the keys changed",
            words::BACKUP_ASKED,
            Some("Back up"),
        ),
        Attention::Told => (
            Tone::Success,
            "Earlier contacts told",
            words::RECOVERY_TOLD_NOTICE,
            Some("Details"),
        ),
    };
    let theme = theme::current(ctx);
    let mut clicked = false;
    let mut later = false;
    TopBottomPanel::top("identity-attention")
        .frame(chrome::surface_frame(ctx, Margin::from(theme.space.sm)))
        .show_separator_line(false)
        .show(ctx, |ui| {
            let mut banner = Banner::new(("identity-attention", identity), tone, text).title(title);
            if let Some(label) = action {
                banner = banner.action(label);
            }
            // Closing the notice of a backup asked for is Later (RD6).
            if attention == Attention::BackupAsked {
                banner = banner.dismissible("Later");
            }
            let shown = banner.show(ui);
            clicked = shown.action;
            later = shown.dismiss;
        });
    if later {
        app.model.postpone_backup(identity);
    }
    if clicked {
        match attention {
            Attention::SheetWaiting | Attention::SheetElsewhere => {
                app.model.open_sheet(identity, SheetPurpose::Waiting);
            }
            Attention::Restoring | Attention::OwnConflict => app.model.open_finish(identity),
            Attention::Undone | Attention::Telling | Attention::Told => {
                app.model.open_recovery(identity);
            }
            Attention::BackupAsked | Attention::BackupPostponed => app.model.open_backup(),
            Attention::Ended => {}
        }
    }
}

/// The content pane: the conversation, the requests, or what to do next.
fn content(ui: &mut egui::Ui, app: &mut App) {
    // The bar at the top ends where the identity card of the sidebar ends.
    ui.add_space(theme::current(ui.ctx()).space.sm);
    match app.model.selection() {
        Some(Selection::Conversation(contact)) => conversation::show(ui, app, contact),
        Some(Selection::Requests) => requests::show(ui, app),
        None => conversation::show_nothing_selected(ui, app),
    }
}

/// The keyboard shortcuts of the main window, while no dialog or question
/// is open: Ctrl+F (Cmd+F on macOS) for the filter of the list, Alt+Up and
/// Alt+Down for the conversation before or after the one shown, Escape to
/// leave the settings. Enter sends, Shift+Enter starts a new line, and
/// Escape closes a dialog, a question or a menu, in their components.
fn shortcuts(ctx: &Context, app: &mut App) {
    if app.model.dialog().is_some() || app.block_request.is_some() || app.asking_to_close() {
        return;
    }
    // The other questions of the window, about a request or someone
    // blocked, hold the keyboard too.
    if app.decline_request.is_some() || app.unblock.is_some() {
        return;
    }
    let find = KeyboardShortcut::new(Modifiers::COMMAND, Key::F);
    let previous = KeyboardShortcut::new(Modifiers::ALT, Key::ArrowUp);
    let next = KeyboardShortcut::new(Modifiers::ALT, Key::ArrowDown);
    let in_settings = matches!(app.view, View::Settings(_));
    // Escape belongs to an open menu first.
    let menu = Popup::is_any_open(ctx);
    let (find, previous, next, leave) = ctx.input_mut(|input| {
        (
            input.consume_shortcut(&find),
            input.consume_shortcut(&previous),
            input.consume_shortcut(&next),
            in_settings && !menu && input.consume_key(Modifiers::NONE, Key::Escape),
        )
    });
    if leave {
        app.view = View::Main;
    }
    if find {
        app.view = View::Main;
        app.narrow_conversation = false;
        app.focus_search = true;
    }
    if (previous || next) && app.view == View::Main {
        sidebar::step(app, next);
    }
}
