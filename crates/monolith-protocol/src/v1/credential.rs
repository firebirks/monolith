//! The credential (`docs/PROTOCOL.md` sections 11.5 and 11.6).

use core::fmt;

use monolith_identity::v1::{
    COMPOSITE_SIGNATURE_LEN, CompositeSecretKey, CompositeSignature, IDENTITY_LEN, Identity,
    KeyState, MLKEM1024_PUBLIC_KEY_LEN, MlKemPublicKey, SUITE, SignatureContext,
    TRANSPORT_COMMITMENT_LEN, TransportKeys, label,
};
use monolith_identity::{
    EndpointEpoch, ONION_SERVICE_KEY_LEN, OnionServiceKey, TRANSPORT_PUBLIC_KEY_LEN,
    TransportPublicKey,
};

use super::card::Card;
use super::{ENDPOINT_ONION_V3, V1Error};
use crate::codec::{Reader, Writer};
use monolith_identity::redact::REDACTED;

/// Length of a credential.
pub const CREDENTIAL_LEN: usize = 5079;

/// Length of the signed bytes of a credential.
pub const CREDENTIAL_SIGNED_LEN: usize = 22 + 1 + 32 + 32 + 8 + 32 + 2 + 32;

/// A credential that decoded (section 11.5): a signed statement by an
/// identity, under one key state, of its transport keys and endpoint as of
/// an epoch. Unverified: nothing of it is true until
/// [`Credential::verify_under`] makes a [`VerifiedCredential`] of it.
///
/// Two credentials are equal if they state the same. The signature is not
/// compared: nothing in the protocol compares signatures (section 10.5).
#[derive(Clone)]
pub struct Credential {
    identity: Identity,
    key_state: [u8; 32],
    epoch: EndpointEpoch,
    transport: TransportKeys,
    endpoint: OnionServiceKey,
    signature: CompositeSignature,
}

/// A credential that passed rules 3 to 6 of section 11.6 against one key
/// state: [`Credential::verify_under`] and [`Credential::issue`] are its
/// only constructors.
///
/// What it shows: the identity was not abandoned at that state, the
/// credential names that state's identity and head, its composite signature
/// verifies with the head's authority keys, and its keys are kept apart.
///
/// What it does not show, because it needs the record the receiver holds
/// of the identity (Stage 3): that the state is still the head of that
/// record, that the record is not in conflict (rule 1), how a card it came
/// with stands to the log beyond the cases [`VerifiedCredential::position`]
/// settles (rule 2), or that the identity is admitted (section 6.2).
///
/// No other code can declare a credential verified:
///
/// ```compile_fail,E0451
/// use monolith_protocol::v1::{Credential, VerifiedCredential};
///
/// fn declare(credential: Credential) -> VerifiedCredential {
///     VerifiedCredential { credential, sequence: 0, commitment: [0; 32] }
/// }
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedCredential {
    credential: Credential,
    sequence: u64,
    /// The commitment to its transport keys, kept because every comparison
    /// of section 11.4 needs it.
    commitment: [u8; TRANSPORT_COMMITMENT_LEN],
}

/// Where a verified credential stands against a card of its identity
/// (section 11.6, rules 2, 7 and 8), as far as the credential and the card
/// alone can tell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardPosition {
    /// At the card's position, stating what the card states (rule 7). The
    /// card's key state is the head the credential verified under, so it is
    /// an event of that log (rule 2).
    AtCard,
    /// Under the card's key state with a greater epoch: a successor of the
    /// card (rule 8), which section 11.4 judges. Rule 2 holds as for
    /// `AtCard`.
    LaterEpoch,
    /// The card names another key state than the head the credential
    /// verified under. Nothing here shows that the card's key state is an
    /// event of the identity's log: rule 2 decides with the log the
    /// receiver holds. If it is one, the credential is a successor of the
    /// card under a later key state (rule 8); if not, the card is refused.
    /// This value is neither, and must not be taken as a successor.
    OtherKeyState,
}

impl PartialEq for Credential {
    fn eq(&self, other: &Self) -> bool {
        self.identity == other.identity
            && self.key_state == other.key_state
            && self.epoch == other.epoch
            && self.transport == other.transport
            && self.endpoint == other.endpoint
    }
}

impl Eq for Credential {}

impl Credential {
    /// Decodes a credential, in the order of section 11.5: the length is
    /// 5079 bytes; the endpoint type is 0x03 with length 32; the epoch is at
    /// least 1; the transport keys and the endpoint are valid keys.
    pub fn decode(bytes: &[u8]) -> Result<Self, V1Error> {
        if bytes.len() != CREDENTIAL_LEN {
            return Err(V1Error::Length);
        }
        let mut reader = Reader::new(bytes);
        let identity = Identity::from_bytes(read(&mut reader)?);
        let key_state = read::<32>(&mut reader)?;
        let epoch = u64::from_be_bytes(read(&mut reader)?);
        let x25519 = read::<TRANSPORT_PUBLIC_KEY_LEN>(&mut reader)?;
        let mlkem = read::<MLKEM1024_PUBLIC_KEY_LEN>(&mut reader)?;
        let endpoint_type = read::<2>(&mut reader)?;
        let endpoint = read::<ONION_SERVICE_KEY_LEN>(&mut reader)?;
        let signature = CompositeSignature::from_bytes(read(&mut reader)?);
        reader.finish().map_err(|_| V1Error::Length)?;

        if endpoint_type != ENDPOINT_ONION_V3 {
            return Err(V1Error::Endpoint);
        }
        let epoch = EndpointEpoch::new(epoch).map_err(|_| V1Error::Epoch)?;
        let x25519 = TransportPublicKey::from_bytes(&x25519)?;
        let mlkem = MlKemPublicKey::from_bytes(&mlkem)?;
        let endpoint = OnionServiceKey::from_bytes(&endpoint)?;
        Ok(Self {
            identity,
            key_state,
            epoch,
            transport: TransportKeys::new(x25519, mlkem),
            endpoint,
            signature,
        })
    }

    /// The encoding, 5079 bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut writer = Writer::with_capacity(CREDENTIAL_LEN);
        writer.raw(self.identity.as_bytes());
        writer.raw(&self.key_state);
        writer.u64(self.epoch.get());
        writer.raw(self.transport.x25519().as_bytes());
        writer.raw(self.transport.mlkem().as_bytes());
        writer.raw(&ENDPOINT_ONION_V3);
        writer.raw(self.endpoint.as_bytes());
        writer.raw(self.signature.as_bytes());
        writer.into_bytes()
    }

    /// The signed bytes, built field by field (section 11.5): the label,
    /// the suite, the identity, the key state, the epoch, the transport
    /// commitment, the endpoint type and length, and the endpoint.
    pub fn signed_bytes(&self) -> Vec<u8> {
        signed_bytes(
            &self.identity,
            &self.key_state,
            self.epoch,
            &self.transport,
            &self.endpoint,
        )
    }

    /// Signs a credential under the head of `state` with its authority
    /// keys `authority`, hedged.
    ///
    /// Refused before anything is signed if the identity is abandoned, if
    /// `authority` is not the head's, or if the keys are not kept apart
    /// (section 10.6: an implementation refuses to sign such a credential).
    /// The result is checked as a receiver would check it.
    pub fn issue(
        state: &KeyState,
        authority: &CompositeSecretKey,
        epoch: EndpointEpoch,
        transport: &TransportKeys,
        endpoint: &OnionServiceKey,
    ) -> Result<VerifiedCredential, V1Error> {
        let head_keys = state.authority_keys().ok_or(V1Error::Abandoned)?;
        if head_keys != authority.public_key() {
            return Err(V1Error::WrongAuthority);
        }
        keys_kept_apart(head_keys.ed25519_component(), transport, endpoint)?;
        let identity = state.identity();
        let key_state = *state.head();
        let signature = authority
            .sign(
                SignatureContext::Credential,
                &signed_bytes(&identity, &key_state, epoch, transport, endpoint),
            )
            .map_err(V1Error::from)?;
        let credential = Self {
            identity,
            key_state,
            epoch,
            transport: transport.clone(),
            endpoint: *endpoint,
            signature,
        };
        credential.verify_under(state)
    }

    /// Signs without the checks of [`Credential::issue`], for tests that
    /// need a credential a receiver must refuse.
    #[cfg(test)]
    pub(crate) fn sign_unchecked(
        identity: Identity,
        key_state: [u8; 32],
        authority: &CompositeSecretKey,
        epoch: EndpointEpoch,
        transport: &TransportKeys,
        endpoint: &OnionServiceKey,
    ) -> Self {
        let signature = authority
            .sign(
                SignatureContext::Credential,
                &signed_bytes(&identity, &key_state, epoch, transport, endpoint),
            )
            .unwrap();
        Self {
            identity,
            key_state,
            epoch,
            transport: transport.clone(),
            endpoint: *endpoint,
            signature,
        }
    }

    /// Checks the credential with the state at the head of the log the
    /// receiver holds of its identity: rules 3 to 6 of section 11.6, in
    /// that order. Rules 1 and 2 need the receiver's record;
    /// [`VerifiedCredential::position`] gives rules 7 and 8 and what it can
    /// of rule 2.
    ///
    /// 3. The identity is not abandoned.
    /// 4. The credential names the identity of the log and, as its key
    ///    state, the digest of the head.
    /// 5. Its composite signature, context `credential`, verifies with the
    ///    head's authority keys.
    /// 6. The endpoint is not the Ed25519 component of the head's authority
    ///    keys, and the X25519 transport key is not the Montgomery form of
    ///    that component or of the endpoint.
    pub fn verify_under(&self, state: &KeyState) -> Result<VerifiedCredential, V1Error> {
        // A state has authority keys exactly when it is not abandoned.
        let authority = state.authority_keys().ok_or(V1Error::Abandoned)?;
        if self.identity != state.identity() {
            return Err(V1Error::WrongIdentity);
        }
        if self.key_state != *state.head() {
            return Err(V1Error::NotHead);
        }
        authority
            .verify(
                SignatureContext::Credential,
                &self.signed_bytes(),
                &self.signature,
            )
            .map_err(|_| V1Error::Signature)?;
        keys_kept_apart(
            authority.ed25519_component(),
            &self.transport,
            &self.endpoint,
        )?;
        Ok(VerifiedCredential {
            credential: self.clone(),
            sequence: state.sequence(),
            commitment: self.transport.commitment(),
        })
    }

    /// Whether the credential states exactly what `card` states: the same
    /// identity, key state, epoch, transport commitment and endpoint. This
    /// is check 4 of section 4.4 between the card and the credential of
    /// message 3. It looks at no signature and no log: it says that the two
    /// agree, not that either is true.
    pub fn states_card(&self, card: &Card) -> bool {
        *card.identity() == self.identity
            && card.key_state() == &self.key_state
            && card.epoch() == self.epoch
            && *card.transport_commitment() == self.transport.commitment()
            && card.endpoint() == &self.endpoint
    }

    /// The identity it names.
    pub const fn identity(&self) -> &Identity {
        &self.identity
    }

    /// The key state it is under: the digest of an event of the log.
    pub const fn key_state(&self) -> &[u8; 32] {
        &self.key_state
    }

    /// The epoch.
    pub const fn epoch(&self) -> EndpointEpoch {
        self.epoch
    }

    /// The transport keys.
    pub const fn transport(&self) -> &TransportKeys {
        &self.transport
    }

    /// The endpoint: an onion service key.
    pub const fn endpoint(&self) -> &OnionServiceKey {
        &self.endpoint
    }
}

impl VerifiedCredential {
    /// The credential.
    pub const fn credential(&self) -> &Credential {
        &self.credential
    }

    /// The identity it names, which is that of the log it verified with.
    pub const fn identity(&self) -> &Identity {
        &self.credential.identity
    }

    /// The transport keys it states.
    pub const fn transport(&self) -> &TransportKeys {
        &self.credential.transport
    }

    /// The commitment to its transport keys (section 11.1).
    pub const fn transport_commitment(&self) -> &[u8; TRANSPORT_COMMITMENT_LEN] {
        &self.commitment
    }

    /// The epoch under its key state.
    pub const fn epoch(&self) -> EndpointEpoch {
        self.credential.epoch
    }

    /// The endpoint it states.
    pub const fn endpoint(&self) -> &OnionServiceKey {
        &self.credential.endpoint
    }

    /// The key state it verified under: the digest of the head it names.
    pub const fn key_state(&self) -> &[u8; 32] {
        &self.credential.key_state
    }

    /// The sequence number of the head it verified under.
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Where it stands against `card` (section 11.6, rules 7 and 8, and
    /// rule 2 where the card names the same key state).
    ///
    /// Refused: a card of another identity; under the card's key state, an
    /// epoch below the card's (older than the card), or the card's epoch
    /// with another transport commitment or endpoint. A card under another
    /// key state gives [`CardPosition::OtherKeyState`], which leaves rule 2
    /// to the receiver's log.
    pub fn position(&self, card: &Card) -> Result<CardPosition, V1Error> {
        let credential = &self.credential;
        if *card.identity() != credential.identity {
            return Err(V1Error::WrongIdentity);
        }
        if card.key_state() != &credential.key_state {
            return Ok(CardPosition::OtherKeyState);
        }
        match credential.epoch.get().cmp(&card.epoch().get()) {
            core::cmp::Ordering::Less => Err(V1Error::OlderThanCard),
            core::cmp::Ordering::Greater => Ok(CardPosition::LaterEpoch),
            core::cmp::Ordering::Equal => {
                if credential.states_card(card) {
                    Ok(CardPosition::AtCard)
                } else {
                    Err(V1Error::CardMismatch)
                }
            }
        }
    }
}

impl fmt::Debug for VerifiedCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedCredential")
            .field("sequence", &self.sequence)
            .field("credential", &self.credential)
            .finish()
    }
}

fn read<const N: usize>(reader: &mut Reader<'_>) -> Result<[u8; N], V1Error> {
    reader.array::<N>().map_err(|_| V1Error::Length)
}

fn signed_bytes(
    identity: &Identity,
    key_state: &[u8; 32],
    epoch: EndpointEpoch,
    transport: &TransportKeys,
    endpoint: &OnionServiceKey,
) -> Vec<u8> {
    let mut writer = Writer::with_capacity(CREDENTIAL_SIGNED_LEN);
    writer.raw(label::CREDENTIAL.as_bytes());
    writer.u8(SUITE);
    writer.raw(identity.as_bytes());
    writer.raw(key_state);
    writer.u64(epoch.get());
    writer.raw(&transport.commitment());
    writer.raw(&ENDPOINT_ONION_V3);
    writer.raw(endpoint.as_bytes());
    writer.into_bytes()
}

/// Rule 6 of section 11.6: the endpoint is not the Ed25519 component of
/// the authority keys, and the X25519 transport key is not the Montgomery
/// form of that component or of the endpoint.
fn keys_kept_apart(
    authority_ed25519: &[u8; 32],
    transport: &TransportKeys,
    endpoint: &OnionServiceKey,
) -> Result<(), V1Error> {
    if endpoint.as_bytes() == authority_ed25519
        || transport.x25519().is_montgomery_form_of(authority_ed25519)
        || transport
            .x25519()
            .is_montgomery_form_of(endpoint.as_bytes())
    {
        return Err(V1Error::KeySeparation);
    }
    Ok(())
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credential")
            .field("epoch", &self.epoch.get())
            .field("rest", &REDACTED)
            .finish()
    }
}

// The layout's sizes, checked when the crate is built.
const _: () = assert!(
    IDENTITY_LEN
        + 32
        + 8
        + TRANSPORT_PUBLIC_KEY_LEN
        + MLKEM1024_PUBLIC_KEY_LEN
        + 2
        + ONION_SERVICE_KEY_LEN
        + COMPOSITE_SIGNATURE_LEN
        == CREDENTIAL_LEN
);
