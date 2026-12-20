//! The presentation functions of the desktop client under arbitrary text:
//! `prepare`, `preview`, `sendable` and the name helpers. Nothing panics;
//! what is drawn is bounded by the rendering limits of
//! `RESOURCE_LIMITS.md` section 10; no invisible or direction-changing
//! character reaches the output as itself, only as its `<U+XXXX>` mark;
//! the text of an unexpanded message is a prefix of the expanded one;
//! a preview is one line of the start of the text, cut at the character
//! limit; a draft is sendable
//! exactly when it holds a character that is not white space and is not
//! longer than a message may be.
//!
//! The first byte selects: bit 0 expands the message, bits 1 to 3 the
//! character limit of the preview, bit 4 removes the local name. The rest
//! is the text, taken lossily as UTF-8. The name helpers get the first half
//! of the text (cut at a character) as the name and the second half as the
//! fingerprint.
//!
//! The classes of characters and of white space are written out here from
//! `PROTOCOL.md` section 9, independently of `present.rs`: the C0 and C1
//! controls and DEL that every text field rejects (tab, line feed and
//! carriage return are not among them), the characters that list rejects
//! as drawn as nothing or changing direction, and the format controls of
//! Egyptian hieroglyphs. U+2800 and U+FFFC, drawn as a blank and a box,
//! are in that list but not in the set `present.rs` shows, so they are
//! not checked.

#![no_main]

use libfuzzer_sys::fuzz_target;
use monolith_ui_model::data::{ContactView, IdentityView};
use monolith_ui_model::ids::{UiContactId, UiIdentityId};
use monolith_ui_model::present::{
    MAX_MESSAGE_BYTES, MAX_RENDERED_MESSAGE_LINES, PREVIEW_BYTES_PER_CHAR, contact_name,
    ended_contact_name, fallback_contact_name, first_group, identity_name, prepare, preview,
    sendable,
};

/// Controls, or drawn as nothing or changing the direction of text: shown
/// as a mark.
const INVISIBLE: [(u32, u32); 22] = [
    (0x0000, 0x0008),
    (0x000B, 0x000C),
    (0x000E, 0x001F),
    (0x007F, 0x009F),
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180E, 0x180E),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFFB),
    (0x13430, 0x1343F),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE00FF),
    (0xE01F0, 0xE0FFF),
];

/// The characters with the Unicode property White_Space.
const WHITE_SPACE: [(u32, u32); 10] = [
    (0x0009, 0x000D),
    (0x0020, 0x0020),
    (0x0085, 0x0085),
    (0x00A0, 0x00A0),
    (0x1680, 0x1680),
    (0x2000, 0x200A),
    (0x2028, 0x2029),
    (0x202F, 0x202F),
    (0x205F, 0x205F),
    (0x3000, 0x3000),
];

const PREVIEW_LIMITS: [usize; 8] = [0, 1, 2, 5, 12, 40, 80, 300];

fn in_table(table: &[(u32, u32)], character: char) -> bool {
    let value = u32::from(character);
    table
        .iter()
        .any(|(low, high)| (*low..=*high).contains(&value))
}

fn invisible(character: char) -> bool {
    in_table(&INVISIBLE, character)
}

fn white_space(character: char) -> bool {
    in_table(&WHITE_SPACE, character)
}

fn check_names(name: &str, fingerprint: &str, no_name: bool) {
    let group = first_group(fingerprint);
    assert!(fingerprint.starts_with(group));
    assert!(!group.contains(' '));
    assert!(group.len() == fingerprint.len() || fingerprint[group.len()..].starts_with(' '));

    let local = (!no_name).then(|| name.to_owned());
    let expected_fallback = format!("Contact {group}");
    assert_eq!(fallback_contact_name(fingerprint), expected_fallback);
    assert_eq!(
        ended_contact_name(fingerprint),
        format!("Former contact {group}")
    );

    let contact = ContactView {
        id: UiContactId::new(UiIdentityId::from_bytes([1; 16]), [2; 16]),
        name: local.clone(),
        fingerprint: fingerprint.to_owned(),
        full_fingerprint: String::new(),
        accepted: true,
        verified: false,
        invitation: false,
        standing: monolith_ui_model::ContactStanding::Active,
        key_changes: None,
        card_waiting: false,
        waiting: false,
        connection_change: None,
    };
    let shown = contact_name(&contact);
    match &local {
        Some(given) if !given.is_empty() => assert_eq!(&shown, given),
        _ => assert_eq!(shown, expected_fallback),
    }

    let identity = IdentityView {
        id: UiIdentityId::from_bytes([1; 16]),
        name: local.clone(),
        fingerprint: fingerprint.to_owned(),
        full_fingerprint: String::new(),
        recovery: monolith_ui_model::Recovery::Confirmed,
        standing: monolith_ui_model::IdentityStanding::Active,
        conflict: false,
        key_changes: 0,
        key_change: monolith_ui_model::KeyChange::None,
        restore: monolith_ui_model::RestoreState::None,
        last_backup: None,
        backup_needed: monolith_ui_model::BackupNeeded::None,
        undoable: false,
        connection_code: String::new(),
    };
    let shown = identity_name(&identity);
    match &local {
        Some(given) if !given.is_empty() => assert_eq!(&shown, given),
        _ => assert_eq!(shown, format!("Identity {group}")),
    }
}

fn check_prepare(text: &str, expanded: bool) {
    let prepared = prepare(text, expanded);
    let shown = &prepared.text;

    // No invisible character is drawn as itself.
    assert!(!shown.chars().any(invisible), "an invisible character");
    // Each character becomes at most a mark of nine characters.
    assert!(shown.chars().count() <= text.chars().count().saturating_mul(9));
    assert!(shown.len() <= text.len().saturating_mul(8));

    // A text too short to hold an over-long cluster comes out exactly as
    // the rules say.
    if text.chars().count() <= 16 {
        let mut expected = String::new();
        for character in text.chars() {
            if invisible(character) {
                expected.push_str(&format!("<U+{:04X}>", u32::from(character)));
            } else {
                expected.push(character);
            }
        }
        assert_eq!(shown, &expected);
        assert!(!prepared.collapsed);
    }

    let newlines = shown.matches('\n').count();
    let input_newlines = text.matches('\n').count();
    assert!(newlines <= input_newlines);
    if expanded {
        assert!(!prepared.collapsed);
    } else {
        assert!(newlines < MAX_RENDERED_MESSAGE_LINES);
        // Collapsed exactly when a line past the limit was left out.
        assert_eq!(
            prepared.collapsed,
            input_newlines >= MAX_RENDERED_MESSAGE_LINES
        );
        if prepared.collapsed {
            assert_eq!(newlines, MAX_RENDERED_MESSAGE_LINES - 1);
        }
        // The unexpanded text is a prefix of the expanded one.
        let full = prepare(text, true);
        assert!(full.text.starts_with(shown.as_str()));
        if !prepared.collapsed {
            assert_eq!(&full.text, shown);
        }
    }
}

fn check_preview(text: &str, limit: usize) {
    let shown = preview(text, limit);
    assert!(!shown.chars().any(invisible), "an invisible character");
    assert!(shown.chars().count() <= limit.saturating_add(1));
    assert!(!shown.starts_with(' '));
    assert!(shown.chars().all(|c| c == ' ' || !white_space(c)));

    // A preview reads only the start of the text, a fixed number of bytes
    // for each character it can show, cut at a character; a text longer
    // than that counts as cut.
    let mut end = text
        .len()
        .min((limit + 1).saturating_mul(PREVIEW_BYTES_PER_CHAR));
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let unread = end < text.len();

    // What the preview shows is the words of the prepared start, joined
    // by single spaces, up to the limit.
    let prepared = prepare(&text[..end], false);
    let words: Vec<&str> = prepared
        .text
        .split(white_space)
        .filter(|word| !word.is_empty())
        .collect();
    let full = words.join(" ");
    let full_len = full.chars().count();
    if full_len <= limit && !prepared.collapsed {
        // Nothing was cut within what was read: the line as it is, with an
        // ellipsis only if the text goes on.
        if unread {
            assert_eq!(shown, format!("{full}\u{2026}"));
        } else {
            assert_eq!(shown, full);
        }
        return;
    }
    // The text before the ellipsis is a prefix of the full line, within the
    // limit. The text may end in an ellipsis of its own, so a missing one
    // is only noticed where the line is longer than the limit.
    let kept = shown.strip_suffix('\u{2026}').unwrap_or(&shown);
    assert!(kept.chars().count() <= limit);
    assert!(
        full.starts_with(kept.trim_end_matches(' ')),
        "the preview is not a prefix of the line"
    );
    if full_len > limit {
        assert!(
            shown.ends_with('\u{2026}'),
            "no ellipsis where the line was cut"
        );
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let text = String::from_utf8_lossy(rest);
    let text: &str = &text;

    check_prepare(text, selector & 1 != 0);
    check_prepare(text, selector & 1 == 0);
    check_preview(text, PREVIEW_LIMITS[usize::from((selector >> 1) & 7)]);

    let expected = text.len() <= MAX_MESSAGE_BYTES && text.chars().any(|c| !white_space(c));
    assert_eq!(sendable(text), expected);

    let mut middle = text.len() / 2;
    while !text.is_char_boundary(middle) {
        middle -= 1;
    }
    let (name, fingerprint) = text.split_at(middle);
    check_names(name, fingerprint, selector & 0x10 != 0);
});
