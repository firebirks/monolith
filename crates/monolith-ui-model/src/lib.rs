//! The state of the Monolith desktop client
//! (`docs/adr/0011-ui-security-boundary.md`): what the runtime said, kept
//! per local identity; what the user is doing; and the commands and
//! updates between the model and the bridge to the runtime.
//!
//! This crate depends on no Monolith crate and on no GUI toolkit. It names
//! everything by handles of its own ([`ids`]), holds no object of the
//! runtime, and changes what it shows of the runtime's state only with the
//! answers of the runtime's queries.

pub mod data;
pub mod failure;
pub mod ids;
pub mod model;
pub mod present;
pub mod prose;
pub mod protocol;
pub mod words;

pub use data::{
    AttemptOutcome, BackupAgainst, BackupChanges, BackupNeeded, BackupStanding, BlockedView,
    ConnectionChangeView, ContactStanding, ContactView, ConversationView, Deferral, EarlierContact,
    EarlierStatus, EvidenceView, FirstRound, HeadAgainst, IdentityCheckView, IdentityStanding,
    IdentityView, InvitationView, KeyChange, LastBackup, Listed, MaterialCheckView, MessageView,
    ReachedView, Recovery, RecoveryCounts, RecoveryInfo, RequestMode, RequestView, RestoreState,
    RestoreView, Room, RuntimeEvent, Service, SheetCheckView, SheetMade, SheetStanding, SheetView,
    Status, TorCheck, TransferReason, TransferStatus, TransferView, UndoneView,
};
pub use failure::Failure;
pub use ids::{
    UiBlockedId, UiContactId, UiIdentityId, UiInvitationId, UiMessageId, UiRequestId, UiTransferId,
};
pub use model::{
    Asked, Attention, Confirmation, Dialog, Flow, Lifecycle, Model, Notice, NoticeKind, Phase,
    RowState, Selection, SheetPurpose, SheetStage, SidebarRow, Slice, Step, Thread, TorIndicator,
    TransferItem, TransferKey, TransferPhase, Unsent, Waiting,
};
pub use prose::{Prose, Span};
pub use protocol::{
    Command, CommandId, IdentitySnapshot, Outcome, ProfileOnDisk, SHARED_CARD_LABEL, Update,
};
