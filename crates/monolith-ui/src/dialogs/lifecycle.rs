//! The dialogs of the lifecycle of an identity (`docs/IDENTITY_LIFECYCLE.md`
//! sections 5, 6 and 8): its recovery sheet, a move to new keys, its end,
//! the end of a restore from a backup, a contact in conflict, a backup of
//! the profile, and the new connection keys of a contact
//! (`docs/PROTOCOL.md` section 11.4, rule 5).
//!
//! The recovery sheet is a secret. It is shown only once the user asked to
//! see it, never selectable and never copied, and its QR code lives in the
//! window only while it is shown. The code the user types back is kept in
//! no undo history and goes when the dialog does. A step that cannot be
//! undone needs a box the user ticks, never ticked for them, and Enter
//! never takes it.

use egui::{Context, Id, Ui};
use monolith_ui_kit::banner::{Banner, InlineError, Tone};
use monolith_ui_kit::button::Button;
use monolith_ui_kit::checkbox::Checkbox;
use monolith_ui_kit::modal::Modal;
use monolith_ui_kit::qr::{QrCode, QrMatrix};
use monolith_ui_kit::text::Text;
use monolith_ui_kit::text_field::{self, TextField};
use monolith_ui_kit::theme::{self, Theme};
use monolith_ui_model::{
    Dialog, EvidenceView, Failure, Flow, IdentityView, Recovery, RestoreView, SheetPurpose,
    SheetStage, SheetView, Step, UiContactId, UiIdentityId, present, words,
};

use super::{caption, close, error_line, field_label, loading, nothing_focused, paragraph, sunken};
use crate::app::{App, SheetQr};

/// The most characters the field of a recovery code takes: a code is 58,
/// with room for the spaces and dashes a user types between groups.
const CODE_CHARS: usize = 128;

/// The most characters of a path typed.
const PATH_CHARS: usize = 1024;

/// Failures that belong to the field of a recovery code.
pub(super) const CODE_ERRORS: &[Failure] = &[
    Failure::SheetMistyped,
    Failure::SheetUsed,
    Failure::SheetNotCurrent,
    Failure::SheetAhead,
];

/// Failures that belong to the field of a path.
const PATH_ERRORS: &[Failure] = &[Failure::FileExists, Failure::SavePlaceRefused];

/// The salts of the fields that hold a secret or a path.
const CODE_FIELD: &str = "lifecycle-code";
const PATH_FIELD: &str = "lifecycle-path";
/// The passphrase of a backup checked.
pub(super) const PASS_FIELD: &str = "lifecycle-passphrase";

/// Draws the lifecycle dialog that is open.
pub(super) fn show(ctx: &Context, app: &mut App) {
    let Some(lifecycle) = app.model.lifecycle() else {
        forget(ctx, app);
        return;
    };
    match &lifecycle.flow {
        Flow::Sheet { .. } => sheet(ctx, app),
        Flow::Move { .. } => move_keys(ctx, app),
        Flow::End { .. } => end(ctx, app),
        Flow::Finish { .. } => finish(ctx, app),
        Flow::Conflict { .. } => conflict(ctx, app),
        Flow::Backup { .. } => backup(ctx, app),
        Flow::Recovery { .. } => super::recovery::recovery(ctx, app),
        Flow::Check { .. } => super::recovery::check(ctx, app),
        Flow::Connection { .. } => connection_change(ctx, app),
    }
}

/// Drops what the window kept of a lifecycle dialog that is gone: the QR
/// code of the sheet, and what egui kept of the code typed.
pub(super) fn forget(ctx: &Context, app: &mut App) {
    if app.sheet_qr.take().is_some() || field_known(ctx) {
        text_field::forget(ctx, edit_id(CODE_FIELD));
        text_field::forget(ctx, edit_id(PATH_FIELD));
        text_field::forget(ctx, edit_id(PASS_FIELD));
        ctx.data_mut(|data| data.remove::<bool>(known_key()));
    }
}

fn known_key() -> Id {
    Id::new("monolith-lifecycle-field-known")
}

fn field_known(ctx: &Context) -> bool {
    ctx.data(|data| data.get_temp::<bool>(known_key()))
        .unwrap_or(false)
}

fn edit_id(salt: &'static str) -> Id {
    TextField::new(salt, &mut String::new()).edit_id()
}

/// Notes that a field of a lifecycle dialog was drawn: what egui keeps of
/// it is dropped with the dialog.
pub(super) fn remember_field(ui: &Ui) {
    ui.ctx()
        .data_mut(|data| data.insert_temp(known_key(), true));
}

/// What every lifecycle dialog reads of itself.
pub(super) struct State {
    pub(super) identity: Option<UiIdentityId>,
    pub(super) busy: bool,
    pub(super) error: Option<Failure>,
}

pub(super) fn state(app: &App) -> Option<State> {
    let lifecycle = app.model.lifecycle()?;
    Some(State {
        identity: lifecycle.identity,
        busy: lifecycle.busy.is_some(),
        error: lifecycle.error,
    })
}

fn identity_view(app: &App, identity: Option<UiIdentityId>) -> Option<IdentityView> {
    let identity = identity?;
    app.model
        .identities()
        .iter()
        .find(|view| view.id == identity)
        .cloned()
}

/// The field of a recovery code: visible, as the user copies it from paper,
/// but in no undo history.
pub(super) fn code_field(
    ui: &mut Ui,
    app: &mut App,
    busy: bool,
    error: Option<&str>,
    focus: bool,
) -> bool {
    ui.ctx()
        .data_mut(|data| data.insert_temp(known_key(), true));
    let Some(code) = app.model.lifecycle_code_mut() else {
        return false;
    };
    TextField::new(CODE_FIELD, &mut **code)
        .label("Recovery code")
        .hint("Type the code of the sheet, group by group")
        .no_history(true)
        .char_limit(CODE_CHARS)
        .enabled(!busy)
        .error(error)
        .request_focus(focus)
        .show(ui)
        .submitted
}

/// The field of a path of a new file.
pub(super) fn path_field(
    ui: &mut Ui,
    app: &mut App,
    label: &str,
    busy: bool,
    error: Option<&str>,
) -> bool {
    ui.ctx()
        .data_mut(|data| data.insert_temp(known_key(), true));
    let Some(place) = app.model.lifecycle_place_mut() else {
        return false;
    };
    TextField::new(PATH_FIELD, place)
        .label(label)
        .help(Some(
            "The full path of a new file. Monolith never replaces a file.",
        ))
        .char_limit(PATH_CHARS)
        .enabled(!busy)
        .error(error)
        .show(ui)
        .submitted
}

fn code_typed(app: &App) -> bool {
    app.model
        .lifecycle()
        .is_some_and(|lifecycle| !lifecycle.code.trim().is_empty())
}

pub(super) fn place_typed(app: &App) -> bool {
    app.model
        .lifecycle()
        .is_some_and(|lifecycle| match &lifecycle.flow {
            Flow::Sheet { place, .. } | Flow::Backup { place, .. } | Flow::Check { place, .. } => {
                !present::typed_path(place).is_empty()
            }
            _ => false,
        })
}

/// The failures of a field, and the others.
pub(super) fn split(
    error: Option<Failure>,
    field: &[Failure],
) -> (Option<&'static str>, Option<Failure>) {
    super::split_error(error, field)
}

// ---- The recovery sheet ----

/// The QR code of the sheet shown, made once for it.
fn sync_sheet_qr(
    shown: &mut Option<SheetQr>,
    identity: Option<UiIdentityId>,
    sheet: Option<&SheetView>,
) {
    let (Some(identity), Some(sheet)) = (identity, sheet) else {
        *shown = None;
        return;
    };
    if shown
        .as_ref()
        .is_some_and(|qr| qr.identity == identity && qr.number == sheet.number)
    {
        return;
    }
    *shown = QrMatrix::encode_bytes(&sheet.qr)
        .ok()
        .map(|matrix| SheetQr {
            identity,
            number: sheet.number,
            matrix,
        });
}

fn sheet_title(purpose: SheetPurpose) -> &'static str {
    match purpose {
        SheetPurpose::Created | SheetPurpose::Waiting => "Your recovery sheet",
        SheetPurpose::Moved | SheetPurpose::Recovered => "Your new recovery sheet",
    }
}

fn sheet_opening(purpose: SheetPurpose) -> &'static str {
    match purpose {
        SheetPurpose::Created => words::SHEET_CREATED,
        SheetPurpose::Waiting => words::SHEET_WAITING,
        SheetPurpose::Moved => words::SHEET_MOVED,
        SheetPurpose::Recovered => words::SHEET_RECOVERED,
    }
}

fn sheet(ctx: &Context, app: &mut App) {
    let theme = theme::current(ctx);
    let Some(State {
        identity,
        busy,
        error,
    }) = state(app)
    else {
        return;
    };
    let Some(Flow::Sheet {
        purpose,
        stage,
        sheet,
        printed,
        understood,
        ..
    }) = app.model.lifecycle().map(|lifecycle| &lifecycle.flow)
    else {
        return;
    };
    let (purpose, stage, printed, understood) = (*purpose, *stage, *printed, *understood);
    let shown = matches!(stage, SheetStage::Show);
    sync_sheet_qr(
        &mut app.sheet_qr,
        identity,
        sheet.as_ref().filter(|_| shown),
    );
    let elsewhere = identity_view(app, identity)
        .is_some_and(|view| view.recovery == Recovery::WaitingElsewhere);
    match stage {
        SheetStage::Explain => sheet_explain(ctx, app, &theme, purpose, elsewhere, busy, error),
        SheetStage::Show => sheet_show(ctx, app, &theme, purpose, busy, error),
        SheetStage::Print => sheet_print(ctx, app, &theme, printed, busy, error),
        SheetStage::Check => sheet_check(ctx, app, &theme, purpose, busy, error),
        SheetStage::Checked => sheet_checked(ctx, app, &theme, purpose),
        SheetStage::Decline => sheet_decline(ctx, app, &theme, understood, busy, error),
    }
}

/// Whether the identity of the open dialog has a recovery that can still
/// be undone, and the number of the sheet that recovery used: the sheet
/// of the head of the backup (`docs/STAGE4_1_RECOVERY.md` section 4.6).
fn undoable(app: &App) -> Option<u64> {
    identity_view(
        app,
        app.model
            .lifecycle()
            .and_then(|lifecycle| lifecycle.identity),
    )
    .filter(|view| view.undoable)
    .map(|view| view.key_changes)
}

fn sheet_explain(
    ctx: &Context,
    app: &mut App,
    theme: &Theme,
    purpose: SheetPurpose,
    elsewhere: bool,
    busy: bool,
    error: Option<Failure>,
) {
    let may_stop = purpose == SheetPurpose::Recovered && undoable(app).is_some();
    let (mut main, mut later, mut decline) = (false, false, false);
    let out = Modal::new("sheet-explain", sheet_title(purpose))
        .dismissable(!busy)
        .show(
            ctx,
            |ui| {
                paragraph(ui, theme, sheet_opening(purpose));
                if may_stop {
                    ui.add_space(theme.space.xs);
                    paragraph(ui, theme, words::SHEET_MAY_STOP);
                }
                if elsewhere {
                    ui.add_space(theme.space.xs);
                    paragraph(
                        ui,
                        theme,
                        "This device no longer holds the sheet: type its code to check it.",
                    );
                }
                ui.add_space(theme.space.xs);
                for line in [
                    words::SHEET_SECRET,
                    words::SHEET_KEEP_APART,
                    words::SHEET_NO_PHOTO,
                    words::SHEET_NEEDS_BACKUP,
                ] {
                    bullet(ui, theme, line);
                }
                ui.add_space(theme.space.xs);
                caption(ui, theme, words::SHEET_LATER);
                error_line(ui, error);
            },
            |ui| {
                let label = if elsewhere {
                    "Type the code"
                } else {
                    "Show my recovery sheet"
                };
                main = ui.add(Button::primary(label).busy(busy)).clicked();
                later = ui.add(Button::secondary("Later").enabled(!busy)).clicked();
                decline = ui
                    .add(Button::quiet_danger("I do not want one").enabled(!busy))
                    .clicked();
            },
        );
    if main && !busy {
        if elsewhere {
            app.model.sheet_step(SheetStage::Check);
        } else {
            app.model.confirm();
        }
    } else if decline && !busy {
        app.model.sheet_step(SheetStage::Decline);
    } else if later || out.close_requested {
        close(app);
    }
}

pub(super) fn bullet(ui: &mut Ui, theme: &Theme, line: &str) {
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = theme.space.xs;
        ui.add(Text::new("-", &theme.text.body, theme.color.text_secondary));
        paragraph(ui, theme, line);
    });
}

fn sheet_show(
    ctx: &Context,
    app: &mut App,
    theme: &Theme,
    purpose: SheetPurpose,
    busy: bool,
    error: Option<Failure>,
) {
    let identity = state(app).and_then(|state| state.identity);
    let view = identity_view(app, identity);
    let sheet = app
        .model
        .lifecycle()
        .and_then(|lifecycle| match &lifecycle.flow {
            Flow::Sheet { sheet, .. } => sheet.clone(),
            _ => None,
        });
    let lines = sheet.as_ref().map(|sheet| present::code_lines(&sheet.code));
    let matrix = app.sheet_qr.as_ref().map(|qr| &qr.matrix);
    let (mut written, mut print, mut later) = (false, false, false);
    let out = Modal::new("sheet-show", sheet_title(purpose))
        .wide(true)
        .dismissable(!busy)
        .show(
            ctx,
            |ui| {
                let (Some(sheet), Some(lines)) = (&sheet, &lines) else {
                    if busy {
                        loading(ui, theme, "Reading the sheet...");
                    }
                    error_line(ui, error);
                    return;
                };
                Banner::new("sheet-secret", Tone::Warning, words::SHEET_NOT_A_CARD)
                    .title("Secret")
                    .show(ui);
                ui.add_space(theme.space.xs);
                ui.horizontal_top(|ui| {
                    if let Some(matrix) = matrix {
                        ui.add(
                            QrCode::new(matrix, "QR code of your recovery sheet")
                                .max_side(theme.size.qr),
                        );
                        ui.add_space(theme.space.sm);
                    }
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = theme.space.xxs;
                        if let Some(view) = &view {
                            field_label(ui, theme, "Identity");
                            paragraph(ui, theme, &present::identity_name(view));
                            field_label(ui, theme, "Fingerprint");
                            paragraph(ui, theme, &view.fingerprint);
                        }
                        field_label(ui, theme, "Sheet");
                        paragraph(ui, theme, &format!("Number {}", sheet.number));
                        ui.add_space(theme.space.xs);
                        caption(
                            ui,
                            theme,
                            "Monolith cannot scan this QR code; it is for the day you recover \
                             on a device with a camera. The code below is enough.",
                        );
                    });
                });
                ui.add_space(theme.space.xs);
                field_label(ui, theme, "Recovery code");
                sunken(ui, theme, |ui| {
                    // Never selectable: the code is not copied.
                    ui.add(Text::new(
                        lines.as_str(),
                        &theme.text.mono,
                        theme.color.text,
                    ));
                });
                caption(ui, theme, words::SHEET_WRITE);
                ui.add_space(theme.space.xs);
                for line in [
                    words::SHEET_SECRET,
                    words::SHEET_KEEP_APART,
                    words::SHEET_NO_PHOTO,
                ] {
                    bullet(ui, theme, line);
                }
                error_line(ui, error);
            },
            |ui| {
                written = ui
                    .add(Button::primary("I wrote it down").enabled(sheet.is_some()))
                    .clicked();
                print = ui
                    .add(Button::secondary("Save for printing").enabled(sheet.is_some()))
                    .clicked();
                later = ui.add(Button::secondary("Later").enabled(!busy)).clicked();
            },
        );
    if written && !busy {
        app.model.sheet_step(SheetStage::Check);
    } else if print && !busy {
        app.model.sheet_step(SheetStage::Print);
    } else if later || out.close_requested {
        close(app);
    }
}

fn sheet_print(
    ctx: &Context,
    app: &mut App,
    theme: &Theme,
    printed: Option<bool>,
    busy: bool,
    error: Option<Failure>,
) {
    let (path_error, error) = split(error, PATH_ERRORS);
    let typed = place_typed(app);
    let (mut main, mut back, mut submitted) = (false, false, false);
    let out = Modal::new("sheet-print", "Save for printing")
        .dismissable(!busy)
        .show(
            ctx,
            |ui| {
                paragraph(ui, theme, words::PRINT);
                ui.add_space(theme.space.xs);
                match printed {
                    None => {
                        submitted = path_field(ui, app, "Save the page as", busy, path_error);
                    }
                    Some(confirmed) => {
                        let said = if confirmed {
                            "Page saved. Print it, then delete the file."
                        } else {
                            "Page saved, but Monolith could not make sure it is on the disk. \
                             Check the file, print it, then delete it."
                        };
                        Banner::new("sheet-printed", Tone::Success, said).show(ui);
                    }
                }
                error_line(ui, error);
            },
            |ui| {
                let label = if printed.is_some() {
                    "Back to the sheet"
                } else {
                    "Save page"
                };
                main = ui
                    .add(
                        Button::primary(label)
                            .busy(busy)
                            .enabled(printed.is_some() || typed),
                    )
                    .clicked();
                if printed.is_none() {
                    back = ui.add(Button::secondary("Back").enabled(!busy)).clicked();
                }
            },
        );
    if (main || (submitted && typed)) && !busy {
        app.model.confirm();
    } else if back || (out.close_requested && !busy) {
        app.model.sheet_step(SheetStage::Show);
    }
}

fn sheet_check(
    ctx: &Context,
    app: &mut App,
    theme: &Theme,
    purpose: SheetPurpose,
    busy: bool,
    error: Option<Failure>,
) {
    let focus = nothing_focused(ctx);
    let (code_error, error) = split(error, CODE_ERRORS);
    let typed = code_typed(app);
    let elsewhere = identity_view(app, state(app).and_then(|state| state.identity))
        .is_some_and(|view| view.recovery == Recovery::WaitingElsewhere);
    let (mut main, mut back, mut submitted) = (false, false, false);
    let out = Modal::new("sheet-check", sheet_title(purpose))
        .dismissable(!busy)
        .show(
            ctx,
            |ui| {
                paragraph(ui, theme, words::SHEET_CHECK);
                ui.add_space(theme.space.xs);
                submitted = code_field(ui, app, busy, code_error, focus);
                error_line(ui, error);
            },
            |ui| {
                main = ui
                    .add(Button::primary("Check").busy(busy).enabled(typed))
                    .clicked();
                let label = if elsewhere {
                    "Later"
                } else {
                    "Back to the sheet"
                };
                back = ui.add(Button::secondary(label).enabled(!busy)).clicked();
            },
        );
    if (main || submitted) && typed && !busy {
        app.model.confirm();
    } else if back || (out.close_requested && !busy) {
        if elsewhere {
            close(app);
        } else {
            app.model.sheet_step(SheetStage::Show);
        }
    }
}

fn sheet_checked(ctx: &Context, app: &mut App, theme: &Theme, purpose: SheetPurpose) {
    let used = undoable(app).filter(|_| purpose == SheetPurpose::Recovered);
    let (mut backup, mut done) = (false, false);
    let out = Modal::new("sheet-checked", sheet_title(purpose)).show(
        ctx,
        |ui| {
            Banner::new("sheet-checked", Tone::Success, words::SHEET_CHECKED).show(ui);
            ui.add_space(theme.space.xs);
            if let Some(number) = used {
                // The recovery can still be undone: the sheet used never
                // works again, and any other one may yet be needed.
                paragraph(ui, theme, &words::sheet_used(number));
                ui.add_space(theme.space.xs);
                paragraph(ui, theme, words::SHEET_KEEP_OTHERS);
                ui.add_space(theme.space.xs);
                paragraph(ui, theme, words::SHEET_MAY_STOP);
                ui.add_space(theme.space.xs);
            } else if matches!(purpose, SheetPurpose::Moved | SheetPurpose::Recovered) {
                paragraph(ui, theme, words::SHEET_DESTROY_OLD);
                ui.add_space(theme.space.xs);
            }
            paragraph(ui, theme, words::SHEET_KEEP);
        },
        |ui| {
            if !app.model.ephemeral() {
                backup = ui.add(Button::primary("Make a backup")).clicked();
            }
            done = ui.add(Button::secondary("Done")).clicked();
        },
    );
    if backup {
        app.model.open_backup();
    } else if done || out.close_requested {
        close(app);
    }
}

fn sheet_decline(
    ctx: &Context,
    app: &mut App,
    theme: &Theme,
    understood: bool,
    busy: bool,
    error: Option<Failure>,
) {
    let focus = nothing_focused(ctx);
    let mut ticked = understood;
    let (mut decline, mut back) = (false, false);
    let out = Modal::new("sheet-decline", "Decline the recovery sheet?")
        .dismissable(!busy)
        .show(
            ctx,
            |ui| {
                paragraph(ui, theme, words::SHEET_DECLINE);
                ui.add_space(theme.space.xs);
                ui.add(
                    Checkbox::new(&mut ticked, words::SHEET_DECLINE_UNDERSTOOD)
                        .enabled(!busy)
                        .id_salt("sheet-decline-understood"),
                );
                error_line(ui, error);
            },
            |ui| {
                decline = ui
                    .add(
                        Button::danger("Decline the sheet")
                            .busy(busy)
                            .enabled(understood),
                    )
                    .clicked();
                let cancel = ui.add(Button::secondary("Back").enabled(!busy));
                if focus {
                    // Enter must not destroy anything.
                    cancel.request_focus();
                }
                back = cancel.clicked();
            },
        );
    if ticked != understood {
        app.model.set_understood(ticked);
    }
    if decline && ticked && !busy {
        app.model.confirm();
    } else if back || (out.close_requested && !busy) {
        app.model.sheet_step(SheetStage::Explain);
    }
}

// ---- Moving to new keys, and ending the identity ----

fn move_keys(ctx: &Context, app: &mut App) {
    let theme = theme::current(ctx);
    let Some(State { busy, error, .. }) = state(app) else {
        return;
    };
    let Some(Flow::Move { step }) = app.model.lifecycle().map(|lifecycle| &lifecycle.flow) else {
        return;
    };
    let step = *step;
    let focus = nothing_focused(ctx);
    let (code_error, error) = split(error, CODE_ERRORS);
    let typed = code_typed(app);
    let (mut main, mut cancel, mut submitted) = (false, false, false);
    let out = Modal::new("move-to-new-keys", "Move to new keys")
        .dismissable(!busy)
        .show(
            ctx,
            |ui| match step {
                Step::Explain => {
                    paragraph(ui, &theme, words::MOVE);
                    ui.add_space(theme.space.xs);
                    bullet(ui, &theme, words::MOVE_CONTACTS);
                    bullet(ui, &theme, words::MOVE_NEEDS);
                    error_line(ui, error);
                }
                Step::Enter => {
                    paragraph(ui, &theme, words::MOVE_ENTER);
                    ui.add_space(theme.space.xs);
                    submitted = code_field(ui, app, busy, code_error, focus);
                    error_line(ui, error);
                }
            },
            |ui| match step {
                Step::Explain => {
                    main = ui.add(Button::primary("Continue")).clicked();
                    cancel = ui.add(Button::secondary("Cancel")).clicked();
                }
                Step::Enter => {
                    main = ui
                        .add(
                            Button::primary("Move to new keys")
                                .busy(busy)
                                .enabled(typed),
                        )
                        .clicked();
                    cancel = ui.add(Button::secondary("Back").enabled(!busy)).clicked();
                }
            },
        );
    match step {
        Step::Explain if main => app.model.confirm(),
        Step::Enter if (main || submitted) && typed && !busy => app.model.confirm(),
        Step::Enter if cancel && !busy => app.model.lifecycle_step(Step::Explain),
        _ if cancel || out.close_requested => close(app),
        _ => {}
    }
}

fn end(ctx: &Context, app: &mut App) {
    let theme = theme::current(ctx);
    let Some(State { busy, error, .. }) = state(app) else {
        return;
    };
    let Some(Flow::End { step, understood }) =
        app.model.lifecycle().map(|lifecycle| &lifecycle.flow)
    else {
        return;
    };
    let (step, understood) = (*step, *understood);
    let focus = nothing_focused(ctx);
    let (code_error, error) = split(error, CODE_ERRORS);
    let typed = code_typed(app);
    let mut ticked = understood;
    let (mut main, mut cancel) = (false, false);
    let out = Modal::new("end-identity", "End this identity?")
        .dismissable(!busy)
        .show(
            ctx,
            |ui| match step {
                Step::Explain => {
                    paragraph(ui, &theme, words::END);
                    ui.add_space(theme.space.xs);
                    bullet(ui, &theme, words::END_COPIES);
                    bullet(ui, &theme, words::END_DELETE);
                    bullet(ui, &theme, words::END_REMOVE);
                    error_line(ui, error);
                }
                Step::Enter => {
                    paragraph(ui, &theme, words::END_ENTER);
                    ui.add_space(theme.space.xs);
                    // The field does not take Enter: ending needs the box
                    // and the button.
                    let _ = code_field(ui, app, busy, code_error, focus);
                    ui.add_space(theme.space.xs);
                    ui.add(
                        Checkbox::new(&mut ticked, "I understand that this cannot be undone")
                            .enabled(!busy)
                            .id_salt("end-identity-understood"),
                    );
                    error_line(ui, error);
                }
            },
            |ui| match step {
                Step::Explain => {
                    main = ui.add(Button::secondary("Continue")).clicked();
                    let back = ui.add(Button::secondary("Cancel"));
                    if focus {
                        back.request_focus();
                    }
                    cancel = back.clicked();
                }
                Step::Enter => {
                    main = ui
                        .add(
                            Button::danger("End this identity")
                                .busy(busy)
                                .enabled(typed && understood),
                        )
                        .clicked();
                    cancel = ui.add(Button::secondary("Back").enabled(!busy)).clicked();
                }
            },
        );
    if ticked != understood {
        app.model.set_understood(ticked);
    }
    match step {
        Step::Explain if main => app.model.confirm(),
        Step::Enter if main && typed && ticked && !busy => app.model.confirm(),
        Step::Enter if cancel && !busy => app.model.lifecycle_step(Step::Explain),
        _ if cancel || (out.close_requested && !busy) => close(app),
        _ => {}
    }
}

// ---- Finishing a recovery ----

/// A contact that showed the restoring identity its history, in words.
fn reached_line(
    app: &App,
    identity: UiIdentityId,
    contact: Option<UiContactId>,
    fingerprint: &str,
    key_changes: u64,
) -> String {
    let name = contact
        .filter(|contact| contact.identity() == identity)
        .map_or_else(
            || fingerprint.to_owned(),
            |contact| app.model.contact_name(contact),
        );
    words::reached(&name, key_changes)
}

fn finish(ctx: &Context, app: &mut App) {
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
    let Some(Flow::Finish {
        progress,
        evidence,
        asked,
        newest,
    }) = app.model.lifecycle().map(|lifecycle| &lifecycle.flow)
    else {
        return;
    };
    let progress: Option<RestoreView> = progress.clone();
    let evidence: Option<EvidenceView> = evidence.clone();
    let (asked, newest) = (*asked, *newest);
    let lines: Option<Vec<String>> = progress.as_ref().map(|progress| {
        progress
            .reached
            .iter()
            .map(|reached| {
                reached_line(
                    app,
                    identity,
                    reached.contact,
                    &reached.fingerprint,
                    reached.key_changes,
                )
            })
            .collect()
    });
    // No contact has to be reached first: if the backup holds the last
    // move, the newest sheet finishes the recovery on this device
    // (`docs/STAGE4_1_RECOVERY.md` section 4.1, T4).
    let reached = lines.is_some();
    // The sheet given after the furthest move anyone showed, or one given
    // later: a move nobody showed yet cannot be seen from here.
    let lowest_sheet = progress.as_ref().map(|progress| {
        words::lowest_sheet(
            progress.held,
            progress.reached.iter().map(|reached| reached.key_changes),
        )
    });
    let (code_error, error) = split(error, CODE_ERRORS);
    let typed = code_typed(app);
    let mut ticked = newest;
    let (mut main, mut cancel, mut ask, mut refresh) = (false, false, false, false);
    let out = Modal::new("finish-recovery", "Finish the recovery")
        .wide(true)
        .dismissable(!busy)
        .show(
            ctx,
            |ui| {
                paragraph(ui, &theme, words::FINISH);
                ui.add_space(theme.space.xs);
                paragraph(ui, &theme, words::FINISH_CONTACTS);
                ui.add_space(theme.space.xs);
                field_label(ui, &theme, "What your contacts showed");
                match &lines {
                    None => loading(ui, &theme, "Reading what your contacts showed..."),
                    Some(lines) if lines.is_empty() => {
                        caption(ui, &theme, words::FINISH_NO_CONTACT);
                    }
                    Some(lines) => {
                        for line in lines {
                            bullet(ui, &theme, line);
                        }
                    }
                }
                if let (Some(number), None) = (lowest_sheet, &evidence) {
                    caption(ui, &theme, &words::sheet_to_use(number));
                }
                if let Some(count) = asked {
                    caption(
                        ui,
                        &theme,
                        &match count {
                            0 => "No contact could be asked.".to_owned(),
                            1 => "1 contact was asked.".to_owned(),
                            n => format!("{n} contacts were asked."),
                        },
                    );
                }
                ui.horizontal(|ui| {
                    ask = ui
                        .add(Button::secondary("Ask contacts again").enabled(!busy))
                        .clicked();
                    refresh = ui.add(Button::ghost("Refresh").enabled(!busy)).clicked();
                });
                ui.add_space(theme.space.sm);
                if let Some(evidence) = &evidence {
                    Banner::new("own-conflict", Tone::Danger, words::FINISH_OWN_CONFLICT)
                        .title("Two histories")
                        .show(ui);
                    evidence_box(ui, &theme, evidence);
                    error_line(ui, error);
                    return;
                }
                caption(ui, &theme, words::FINISH_NEWEST);
                ui.add(
                    Checkbox::new(&mut ticked, words::FINISH_NEWEST_UNDERSTOOD)
                        .enabled(!busy)
                        .id_salt(("finish-newest", identity)),
                );
                ui.add_space(theme.space.xs);
                let _ = code_field(ui, app, busy, code_error, false);
                error_line(ui, error);
            },
            |ui| {
                if evidence.is_none() {
                    main = ui
                        .add(
                            Button::primary("Finish recovery")
                                .busy(busy)
                                .enabled(reached && newest && typed),
                        )
                        .clicked();
                }
                cancel = ui.add(Button::secondary("Close").enabled(!busy)).clicked();
            },
        );
    if ticked != newest {
        app.model.set_understood(ticked);
    }
    if ask {
        app.model.ask_contacts();
    } else if refresh {
        app.model.refresh_progress();
    } else if main && reached && ticked && typed && !busy {
        app.model.confirm();
    } else if cancel || (out.close_requested && !busy) {
        close(app);
    }
}

/// The two events behind a conflict, as their digests.
fn evidence_box(ui: &mut Ui, theme: &Theme, evidence: &EvidenceView) {
    ui.add_space(theme.space.xs);
    field_label(
        ui,
        theme,
        &format!("At move to new keys number {}", evidence.key_change),
    );
    if let Some(held) = &evidence.held {
        caption(ui, theme, "The version Monolith had:");
        sunken(ui, theme, |ui| {
            ui.add(Text::new(held, &theme.text.mono, theme.color.text).selectable(true));
        });
    }
    caption(ui, theme, "The other version:");
    sunken(ui, theme, |ui| {
        ui.add(Text::new(&evidence.other, &theme.text.mono, theme.color.text).selectable(true));
    });
}

// ---- A contact in conflict ----

fn conflict(ctx: &Context, app: &mut App) {
    let theme = theme::current(ctx);
    let Some(State { busy, error, .. }) = state(app) else {
        return;
    };
    let Some(Flow::Conflict { contact, evidence }) =
        app.model.lifecycle().map(|lifecycle| &lifecycle.flow)
    else {
        return;
    };
    let (contact, evidence) = (*contact, evidence.clone());
    let name = app.model.contact_name(contact);
    let (mut remove, mut done) = (false, false);
    let out = Modal::new(("conflict", contact), "Two versions of this contact")
        .wide(true)
        .show(
            ctx,
            |ui| {
                paragraph(
                    ui,
                    &theme,
                    &format!(
                        "Monolith received two different versions of the history of {name}'s \
                         identity. This can mean that someone else has their recovery sheet."
                    ),
                );
                ui.add_space(theme.space.xs);
                bullet(ui, &theme, words::CONFLICT_BLOCKED);
                bullet(ui, &theme, words::CONFLICT_TALK);
                if busy {
                    loading(ui, &theme, "Reading the two versions...");
                }
                if let Some(evidence) = &evidence {
                    evidence_box(ui, &theme, evidence);
                }
                error_line(ui, error);
            },
            |ui| {
                done = ui.add(Button::primary("Close")).clicked();
                remove = ui
                    .add(Button::quiet_danger("Remove contact").enabled(!busy))
                    .clicked();
            },
        );
    if remove {
        app.model.open(Dialog::RemoveContact {
            contact,
            busy: None,
            error: None,
        });
    } else if done || out.close_requested {
        close(app);
    }
}

// ---- New connection keys of a contact ----

/// The review of the new connection keys of a contact: what they are, why
/// they come, the code to compare with the contact's own, and what waits
/// meanwhile. Confirming needs the box, never ticked for the user, and the
/// button; Not now has the focus, and closing the dialog is Not now.
fn connection_change(ctx: &Context, app: &mut App) {
    let theme = theme::current(ctx);
    let Some(State { busy, error, .. }) = state(app) else {
        return;
    };
    let Some(Flow::Connection {
        contact,
        shown,
        understood,
    }) = app.model.lifecycle().map(|lifecycle| &lifecycle.flow)
    else {
        return;
    };
    let (contact, shown, understood) = (*contact, shown.clone(), *understood);
    let name = app.model.contact_name(contact);
    let focus = nothing_focused(ctx);
    let mut ticked = understood;
    let (mut main, mut later) = (false, false);
    let out = Modal::new(("connection-change", contact), words::NEW_KEYS_TITLE)
        .dismissable(!busy)
        .show(
            ctx,
            |ui| {
                let Some(shown) = &shown else {
                    paragraph(
                        ui,
                        &theme,
                        &format!("No new keys of {name} wait for your confirmation any more."),
                    );
                    error_line(ui, error);
                    return;
                };
                paragraph(ui, &theme, &format!("{name}{}", words::NEW_KEYS));
                ui.add_space(theme.space.xs);
                paragraph(ui, &theme, words::NEW_KEYS_WHY);
                ui.add_space(theme.space.xs);
                paragraph(ui, &theme, words::NEW_KEYS_CHECK);
                ui.add_space(theme.space.xs);
                field_label(ui, &theme, "Connection code");
                sunken(ui, &theme, |ui| {
                    ui.add(
                        Text::new(&shown.code, &theme.text.mono, theme.color.text).selectable(true),
                    );
                });
                ui.add_space(theme.space.xs);
                if shown.from_card {
                    bullet(ui, &theme, words::NEW_KEYS_FROM_CARD);
                }
                if shown.new_address {
                    bullet(ui, &theme, words::NEW_KEYS_NEW_ADDRESS);
                }
                bullet(ui, &theme, words::NEW_KEYS_MEANWHILE);
                bullet(ui, &theme, words::NEW_KEYS_LATER);
                ui.add_space(theme.space.xs);
                ui.add(
                    Checkbox::new(&mut ticked, words::NEW_KEYS_UNDERSTOOD)
                        .enabled(!busy)
                        .id_salt(("connection-change-understood", contact)),
                );
                error_line(ui, error);
            },
            |ui| {
                if shown.is_some() {
                    main = ui
                        .add(
                            Button::primary(words::NEW_KEYS_CONFIRM)
                                .busy(busy)
                                .enabled(understood),
                        )
                        .clicked();
                }
                let way_out = if shown.is_some() {
                    words::NOT_NOW
                } else {
                    "Close"
                };
                let back = ui.add(Button::secondary(way_out).enabled(!busy));
                if focus {
                    back.request_focus();
                }
                later = back.clicked();
            },
        );
    if ticked != understood {
        app.model.set_understood(ticked);
    }
    if main && understood && !busy {
        app.model.confirm();
    } else if later || (out.close_requested && !busy) {
        close(app);
    }
}

// ---- A backup ----

fn backup(ctx: &Context, app: &mut App) {
    let theme = theme::current(ctx);
    let Some(State { busy, error, .. }) = state(app) else {
        return;
    };
    let Some(Flow::Backup { saved, .. }) = app.model.lifecycle().map(|lifecycle| &lifecycle.flow)
    else {
        return;
    };
    let saved = *saved;
    let ephemeral = app.model.ephemeral();
    // The last backup saved from this device, per identity, against what
    // the device knows now (`docs/STAGE4_1_RECOVERY.md` section 10).
    let last: Vec<(String, String)> = app
        .model
        .identities()
        .iter()
        .filter(|view| view.standing != monolith_ui_model::IdentityStanding::Ended)
        .map(|view| {
            let when = view.last_backup.map_or_else(String::new, |last| {
                present::date_time(&*app.calendar, last.time / 1000)
            });
            (
                present::prepare(&present::identity_name(view), false).text,
                words::last_backup(view.last_backup, &when),
            )
        })
        .collect();
    let waiting = app.model.identities().iter().any(|view| {
        matches!(
            view.restore,
            monolith_ui_model::RestoreState::Recovered | monolith_ui_model::RestoreState::Telling
        )
    });
    let (path_error, error) = split(error, PATH_ERRORS);
    let typed = place_typed(app);
    let (mut main, mut cancel, mut submitted) = (false, false, false);
    let out = Modal::new("backup", "Back up your profile")
        .dismissable(!busy)
        .show(
            ctx,
            |ui| {
                paragraph(ui, &theme, words::BACKUP);
                ui.add_space(theme.space.xs);
                paragraph(ui, &theme, words::BACKUP_AND_SHEET);
                ui.add_space(theme.space.xs);
                if waiting {
                    caption(ui, &theme, words::BACKUP_WHILE_WAITING);
                    ui.add_space(theme.space.xs);
                }
                if saved.is_none() && !ephemeral && !last.is_empty() {
                    for (name, said) in &last {
                        field_label(ui, &theme, name);
                        caption(ui, &theme, said);
                    }
                    caption(ui, &theme, words::BACKUP_CANNOT_KNOW);
                    ui.add_space(theme.space.xs);
                }
                match saved {
                    Some(confirmed) => {
                        let said = if confirmed {
                            "Backup saved. Keep it apart from your recovery sheets."
                        } else {
                            "Backup saved, but Monolith could not make sure it is on the disk. \
                             Check the file before you rely on it."
                        };
                        Banner::new("backup-saved", Tone::Success, said).show(ui);
                    }
                    None if !ephemeral => {
                        submitted = path_field(ui, app, "Save the backup as", busy, path_error);
                    }
                    None => {}
                }
                if let Some(failure) = error.filter(|failure| failure.said_in_place()) {
                    ui.add(InlineError::new(failure.message()));
                }
            },
            |ui| {
                if saved.is_some() {
                    main = ui.add(Button::primary("Done")).clicked();
                } else if ephemeral {
                    // Nothing to save: no action that would do nothing.
                    cancel = ui.add(Button::primary("Close")).clicked();
                } else {
                    main = ui
                        .add(
                            Button::primary("Save backup")
                                .busy(busy)
                                .enabled(typed && !ephemeral),
                        )
                        .clicked();
                    cancel = ui.add(Button::secondary("Cancel").enabled(!busy)).clicked();
                }
            },
        );
    if saved.is_some() && main {
        close(app);
    } else if (main || submitted) && typed && !busy && !ephemeral {
        app.model.confirm();
    } else if cancel || (out.close_requested && !busy) {
        close(app);
    }
}
