//! The screens of a recovery on this device (`docs/STAGE4_1_RECOVERY.md`
//! sections 4 and 10): the confirmation before the first show of the new
//! state, the details of a recovery and the end of its wait, and the check
//! of a backup and a sheet.
//!
//! A step that cannot be undone needs a box the user ticks, never ticked
//! for them, and a button that stays disabled until it is; the focus, and
//! with it Enter, starts on the way out ("Not now", "Keep waiting"). Times
//! are the device's local dates and times, to the second.

use egui::{Context, Ui};
use monolith_ui_kit::banner::{Banner, Tone};
use monolith_ui_kit::button::Button;
use monolith_ui_kit::checkbox::Checkbox;
use monolith_ui_kit::modal::Modal;
use monolith_ui_kit::text_field::TextField;
use monolith_ui_kit::theme::{self, Theme};
use monolith_ui_model::{
    EarlierContact, EarlierStatus, Flow, IdentityCheckView, Listed, MaterialCheckView,
    RecoveryInfo, RestoreState, SheetCheckView, SheetMade, UiIdentityId, present, words,
};

use super::lifecycle::{
    CODE_ERRORS, PASS_FIELD, State, bullet, code_field, path_field, place_typed, remember_field,
    split, state,
};
use super::{caption, close, error_line, field_label, loading, nothing_focused, paragraph};
use crate::app::App;

/// The most characters of a passphrase typed.
const PASSPHRASE_CHARS: usize = 256;

/// A time kept in milliseconds since the epoch, as the user reads it.
fn when(app: &App, millis: u64) -> String {
    present::date_time(&*app.calendar, millis / 1000)
}

/// The contacts not told yet, and those told.
fn counts(info: &RecoveryInfo) -> (usize, usize) {
    let waiting = info
        .contacts
        .iter()
        .filter(|earlier| {
            matches!(
                earlier.status,
                EarlierStatus::Prepared | EarlierStatus::Attempted { .. }
            )
        })
        .count();
    (waiting, info.contacts.len().saturating_sub(waiting))
}

/// An earlier contact and where it stands, in words.
fn earlier_line(app: &App, earlier: &EarlierContact) -> String {
    let time = match earlier.status {
        EarlierStatus::Attempted { time, .. } => when(app, time),
        _ => String::new(),
    };
    format!(
        "{}: {}",
        app.model.contact_name(earlier.contact),
        words::earlier_status(earlier.status, &time)
    )
}

fn waiting(earlier: &EarlierContact) -> bool {
    matches!(
        earlier.status,
        EarlierStatus::Prepared | EarlierStatus::Attempted { .. }
    )
}

// ---- The confirmation before the first show (section 4.3) ----

/// The confirmation over the dialog whose operation asked for it. The
/// dialog is not drawn meanwhile: it is back, with why its operation was
/// not done, once the user says "Not now".
pub(super) fn confirmation(ctx: &Context, app: &mut App) {
    let theme = theme::current(ctx);
    let Some(open) = app.model.confirmation() else {
        return;
    };
    let identity = open.identity;
    let reading = open.reading.is_some();
    let confirming = open.confirming.is_some();
    let understood = open.understood;
    let error = open.error;
    let said = open.info.as_ref().map(|info| {
        let (waiting, _) = counts(info);
        let checked = info
            .contacts
            .iter()
            .filter(|earlier| {
                matches!(
                    earlier.status,
                    EarlierStatus::Attempted {
                        outcome: monolith_ui_model::AttemptOutcome::Answered,
                        ..
                    }
                )
            })
            .count();
        words::confirm_first_show(waiting, checked)
    });
    let focus = nothing_focused(ctx);
    let mut ticked = understood;
    let (mut go_on, mut not_now) = (false, false);
    let out = Modal::new(("confirm-recovery", identity), "Tell the new state now?")
        .wide(true)
        .dismissable(!confirming)
        .show(
            ctx,
            |ui| {
                match &said {
                    Some(text) => paragraph(ui, &theme, text),
                    None if reading => loading(ui, &theme, "Reading your earlier contacts..."),
                    None => {}
                }
                ui.add_space(theme.space.xs);
                ui.add(
                    Checkbox::new(&mut ticked, words::CONFIRM_UNDERSTOOD)
                        .enabled(!confirming && said.is_some())
                        .id_salt(("confirm-recovery-understood", identity)),
                );
                error_line(ui, error);
            },
            |ui| {
                go_on = ui
                    .add(
                        Button::danger("Go on")
                            .busy(confirming)
                            .enabled(understood && said.is_some()),
                    )
                    .clicked();
                let back = ui.add(Button::secondary(words::NOT_NOW).enabled(!confirming));
                if focus {
                    back.request_focus();
                }
                not_now = back.clicked();
            },
        );
    if ticked != understood {
        app.model.set_confirmation_understood(ticked);
    }
    if go_on && ticked && !confirming {
        app.model.confirm_recovery();
    } else if not_now || (out.close_requested && !confirming) {
        app.model.not_now();
    }
}

// ---- The details of a recovery, and the end of its wait ----

fn recovery_title(state: RestoreState) -> &'static str {
    match state {
        RestoreState::InConflict => "This identity cannot be recovered",
        RestoreState::Undone => "Recovery undone",
        RestoreState::Restoring => "Recovery not finished",
        RestoreState::Recovered => "Recovered on this device",
        RestoreState::Telling => "Telling your earlier contacts",
        RestoreState::Told => "Earlier contacts told",
        RestoreState::None => "Recovery",
    }
}

/// What the buttons of the details asked.
#[derive(Default)]
struct Asked {
    close: bool,
    end_wait: bool,
    finish: bool,
    dismiss_undone: bool,
    dismiss_summary: bool,
    refresh: bool,
}

pub(super) fn recovery(ctx: &Context, app: &mut App) {
    let theme = theme::current(ctx);
    let Some(State {
        identity,
        busy,
        error,
    }) = state(app)
    else {
        return;
    };
    let Some(identity) = identity else {
        return;
    };
    let Some(Flow::Recovery {
        info,
        ending,
        understood,
    }) = app.model.lifecycle().map(|lifecycle| &lifecycle.flow)
    else {
        return;
    };
    let (info, ending, understood) = (info.clone(), *ending, *understood);
    if ending {
        if let Some(info) = info {
            end_wait(ctx, app, identity, &info, understood, busy, error);
        }
        return;
    }
    let key_changes = app
        .model
        .identities()
        .iter()
        .find(|view| view.id == identity)
        .map_or(0, |view| view.key_changes);
    let title = info
        .as_ref()
        .map_or("Recovery", |info| recovery_title(info.state));
    let focus = nothing_focused(ctx);
    let mut asked = Asked::default();
    let out = Modal::new(("recovery", identity), title)
        .wide(true)
        .dismissable(!busy)
        .show(
            ctx,
            |ui| {
                let Some(info) = &info else {
                    loading(ui, &theme, "Reading the recovery...");
                    error_line(ui, error);
                    return;
                };
                details(ui, app, &theme, info, key_changes);
                error_line(ui, error);
            },
            |ui| {
                let state = info.as_ref().map(|info| info.state);
                let some_waiting = info
                    .as_ref()
                    .is_some_and(|info| info.contacts.iter().any(waiting));
                match state {
                    Some(RestoreState::Undone) => {
                        asked.finish = ui
                            .add(Button::primary("Finish recovery").enabled(!busy))
                            .clicked();
                    }
                    Some(RestoreState::Restoring | RestoreState::InConflict) => {
                        asked.finish = ui.add(Button::primary("Details").enabled(!busy)).clicked();
                    }
                    Some(RestoreState::Told) => {
                        asked.dismiss_summary = ui
                            .add(Button::secondary("Dismiss").enabled(!busy))
                            .clicked();
                    }
                    _ => {}
                }
                let done = ui.add(Button::secondary("Close").enabled(!busy));
                if focus {
                    done.request_focus();
                }
                asked.close = done.clicked();
                if some_waiting {
                    asked.end_wait = ui
                        .add(Button::quiet_danger("Stop waiting...").enabled(!busy))
                        .clicked();
                }
                if info.as_ref().is_some_and(|info| info.undone.is_some()) {
                    asked.dismiss_undone = ui
                        .add(Button::ghost("Dismiss the notice").enabled(!busy))
                        .clicked();
                }
                asked.refresh = ui.add(Button::ghost("Refresh").enabled(!busy)).clicked();
            },
        );
    if asked.end_wait {
        app.model.recovery_step(true);
    } else if asked.finish {
        app.model.open_finish(identity);
    } else if asked.dismiss_undone {
        app.model.dismiss_undone(identity);
    } else if asked.dismiss_summary {
        app.model.dismiss_summary(identity);
    } else if asked.refresh {
        app.model.refresh_recovery();
    } else if asked.close || (out.close_requested && !busy) {
        close(app);
    }
}

/// What a recovery says, by its state (section 4.2).
fn details(ui: &mut Ui, app: &App, theme: &Theme, info: &RecoveryInfo, key_changes: u64) {
    if let Some(undone) = &info.undone {
        undone_notice(
            ui,
            app,
            theme,
            undone.time,
            &undone.sheets,
            &undone.backups,
            key_changes,
        );
        if info.state == RestoreState::Undone {
            return;
        }
        ui.add_space(theme.space.sm);
    }
    match info.state {
        RestoreState::InConflict => {
            Banner::new(
                "recovery-conflict",
                Tone::Danger,
                words::CONFLICT_AFTER_SHOWN,
            )
            .title("Two different moves of this identity exist")
            .show(ui);
        }
        RestoreState::Undone => {}
        RestoreState::Restoring => {
            paragraph(
                ui,
                theme,
                "This identity was restored from a backup and still uses its keys. Finish its \
                 recovery with your newest recovery sheet.",
            );
        }
        RestoreState::Recovered | RestoreState::Telling => {
            let (waiting, told) = counts(info);
            if info.state == RestoreState::Recovered {
                paragraph(ui, theme, &words::recovered(waiting));
            } else {
                paragraph(ui, theme, &words::telling(told, waiting));
            }
            ui.add_space(theme.space.xs);
            if !info.contacts.is_empty() {
                field_label(ui, theme, "Earlier contacts");
                for earlier in &info.contacts {
                    bullet(ui, theme, &earlier_line(app, earlier));
                }
            }
            if let Some(text) = words::recognized(info.recognized) {
                caption(ui, theme, &text);
            }
            ui.add_space(theme.space.xs);
            caption(ui, theme, words::NOT_TOLD_RISK);
            if info.undoable {
                caption(ui, theme, words::SHEET_KEEP_OTHERS);
            } else {
                caption(ui, theme, words::SHEETS_OLDER_DESTROY);
            }
            if waiting > 0 {
                caption(ui, theme, words::END_WAIT_OFFER);
            }
        }
        RestoreState::Told => {
            if let Some(counts) = info.summary {
                paragraph(ui, theme, &words::told(counts));
            }
            ui.add_space(theme.space.xs);
            caption(ui, theme, words::TELLING_DONE);
            caption(ui, theme, words::SHEETS_OLDER_DESTROY);
        }
        RestoreState::None => {
            paragraph(
                ui,
                theme,
                "Nothing to show about a recovery of this identity.",
            );
        }
    }
}

/// The notice of a recovery undone (section 4.6).
fn undone_notice(
    ui: &mut Ui,
    app: &App,
    theme: &Theme,
    time: u64,
    sheets: &Listed<SheetMade>,
    backups: &Listed<u64>,
    key_changes: u64,
) {
    Banner::new("recovery-undone", Tone::Danger, words::UNDONE)
        .title("The recovery on this device was undone")
        .show(ui);
    caption(ui, theme, &format!("Undone {}.", when(app, time)));
    ui.add_space(theme.space.xs);
    if !sheets.listed.is_empty() || sheets.earlier > 0 {
        paragraph(ui, theme, words::UNDONE_SHEETS);
        for sheet in &sheets.listed {
            bullet(
                ui,
                theme,
                &format!(
                    "Sheet number {}, made {}",
                    sheet.number,
                    when(app, sheet.time)
                ),
            );
        }
        if let Some(text) = words::not_listed(sheets.earlier, "sheet", "sheets") {
            caption(ui, theme, &text);
        }
        ui.add_space(theme.space.xs);
    }
    if !backups.listed.is_empty() || backups.earlier > 0 {
        paragraph(ui, theme, words::UNDONE_BACKUPS);
        for time in &backups.listed {
            bullet(ui, theme, &format!("Saved {}", when(app, *time)));
        }
        if let Some(text) = words::not_listed(backups.earlier, "backup", "backups") {
            caption(ui, theme, &text);
        }
        ui.add_space(theme.space.xs);
    }
    caption(ui, theme, words::UNDONE_UNKNOWN);
    ui.add_space(theme.space.xs);
    // Back at the head of the backup: the move the contact showed is the
    // next one, and its sheet the one after the head's.
    paragraph(
        ui,
        theme,
        &words::undone_next(key_changes.saturating_add(2)),
    );
}

/// The confirmation of the end of the wait (section 4.5): every contact
/// still waiting, by name, with its last attempt.
fn end_wait(
    ctx: &Context,
    app: &mut App,
    identity: UiIdentityId,
    info: &RecoveryInfo,
    understood: bool,
    busy: bool,
    error: Option<monolith_ui_model::Failure>,
) {
    let theme = &theme::current(ctx);
    let listed: Vec<String> = info
        .contacts
        .iter()
        .filter(|earlier| waiting(earlier))
        .map(|earlier| earlier_line(app, earlier))
        .collect();
    let focus = nothing_focused(ctx);
    let mut ticked = understood;
    let (mut stop, mut keep) = (false, false);
    let out = Modal::new(("end-wait", identity), "Stop waiting for these contacts?")
        .wide(true)
        .dismissable(!busy)
        .show(
            ctx,
            |ui| {
                field_label(ui, theme, "Still waiting");
                for line in &listed {
                    bullet(ui, theme, line);
                }
                ui.add_space(theme.space.xs);
                for line in words::END_WAIT {
                    bullet(ui, theme, line);
                }
                ui.add_space(theme.space.xs);
                ui.add(
                    Checkbox::new(&mut ticked, words::END_WAIT_UNDERSTOOD)
                        .enabled(!busy)
                        .id_salt(("end-wait-understood", identity)),
                );
                error_line(ui, error);
            },
            |ui| {
                stop = ui
                    .add(
                        Button::danger("Stop waiting")
                            .busy(busy)
                            .enabled(understood && !listed.is_empty()),
                    )
                    .clicked();
                let back = ui.add(Button::secondary(words::KEEP_WAITING).enabled(!busy));
                if focus {
                    back.request_focus();
                }
                keep = back.clicked();
            },
        );
    if ticked != understood {
        app.model.set_understood(ticked);
    }
    if stop && ticked && !busy {
        app.model.confirm();
    } else if keep || (out.close_requested && !busy) {
        app.model.recovery_step(false);
    }
}

// ---- The check of a backup and a sheet (section 10) ----

pub(super) fn check(ctx: &Context, app: &mut App) {
    let theme = theme::current(ctx);
    let Some(State { busy, error, .. }) = state(app) else {
        return;
    };
    let Some(Flow::Check {
        result, passphrase, ..
    }) = app.model.lifecycle().map(|lifecycle| &lifecycle.flow)
    else {
        return;
    };
    let result = result.clone();
    let passphrase_typed = !passphrase.is_empty();
    let typed = place_typed(app) && passphrase_typed;
    let (code_error, error) = split(error, CODE_ERRORS);
    let (mut main, mut cancel) = (false, false);
    let out = Modal::new("check-backup", "Check a backup and a sheet")
        .wide(true)
        .dismissable(!busy)
        .show(
            ctx,
            |ui| {
                if let Some(found) = &result {
                    check_result(ui, app, &theme, found);
                } else {
                    paragraph(ui, &theme, words::CHECK);
                    ui.add_space(theme.space.xs);
                    let _ = path_field(ui, app, "Backup file", busy, None);
                    ui.add_space(theme.space.xs);
                    remember_field(ui);
                    if let Some(passphrase) = app.model.lifecycle_passphrase_mut() {
                        TextField::new(PASS_FIELD, &mut **passphrase)
                            .label("Passphrase of the backup")
                            .secret(true)
                            .no_history(true)
                            .char_limit(PASSPHRASE_CHARS)
                            .enabled(!busy)
                            .show(ui);
                    }
                    ui.add_space(theme.space.xs);
                    caption(
                        ui,
                        &theme,
                        "The code of a recovery sheet, if you want it checked:",
                    );
                    let _ = code_field(ui, app, busy, code_error, false);
                    if busy {
                        loading(ui, &theme, "Opening the backup...");
                    }
                    error_line(ui, error);
                }
                ui.add_space(theme.space.xs);
                caption(ui, &theme, words::CHECK_CANNOT);
            },
            |ui| {
                if result.is_some() {
                    main = ui.add(Button::primary("Done")).clicked();
                } else {
                    main = ui
                        .add(Button::primary("Check").busy(busy).enabled(typed))
                        .clicked();
                    cancel = ui.add(Button::secondary("Cancel").enabled(!busy)).clicked();
                }
            },
        );
    if main && result.is_some() {
        close(app);
    } else if main && typed && !busy {
        app.model.confirm();
    } else if cancel || (out.close_requested && !busy) {
        close(app);
    }
}

/// What the check found: each identity, then the sheet.
fn check_result(ui: &mut Ui, app: &App, theme: &Theme, found: &MaterialCheckView) {
    Banner::new(
        "check-opened",
        Tone::Success,
        "The passphrase opens this backup.",
    )
    .show(ui);
    ui.add_space(theme.space.xs);
    for identity in &found.identities {
        field_label(ui, theme, &identity_name(app, identity));
        paragraph(
            ui,
            theme,
            &words::check_identity(
                identity.in_backup,
                identity.identity.is_some(),
                identity.against,
            ),
        );
        ui.add_space(theme.space.xs);
    }
    match &found.sheet {
        None => {}
        Some(SheetCheckView::NoIdentity) => {
            field_label(ui, theme, "The sheet");
            paragraph(ui, theme, words::CHECK_SHEET_NONE);
        }
        Some(SheetCheckView::Of {
            fingerprint,
            standing,
            finishes,
        }) => {
            field_label(ui, theme, "The sheet");
            let name = found
                .identities
                .iter()
                .find(|identity| identity.fingerprint == *fingerprint)
                .map_or_else(
                    || fingerprint.clone(),
                    |identity| identity_name(app, identity),
                );
            paragraph(ui, theme, &words::check_sheet(*standing, &name));
            paragraph(ui, theme, words::check_finishes(*finishes));
        }
    }
}

/// An identity of the check, by its name on this device, made ready to
/// draw, or by its fingerprint.
fn identity_name(app: &App, identity: &IdentityCheckView) -> String {
    identity
        .identity
        .and_then(|id| app.model.identities().iter().find(|view| view.id == id))
        .map_or_else(
            || format!("Identity {}", identity.fingerprint),
            |view| present::prepare(&present::identity_name(view), false).text,
        )
}
