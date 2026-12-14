# ADR 0020: An inception commits to a kit

Status: accepted by the owner on 2026-12-14, in the brief of Stage 2.1
(security hardening), which authorizes this amendment of the frozen
specification and no other.
Date: 2026-12-14.

## Context

`PROTOCOL.md` section 16.2 rule 1, as frozen on 2026-12-07, required the
inception's authority keys to be non-zero and their commitment to differ
from the event's commitment. It did not require the event's commitment
itself to be non-zero.

The independent audit of Stage 2 (finding AUD-06, experiment E1) showed
the consequence: an inception whose commitment is all zero, signed by its
own authority keys, was valid. It made a key state that no other part of
the specification defines:

- the head has authority keys, which section 16.4 says an abandoned
  identity no longer has;
- the head commits to nothing, so section 16.3 and rule 3 of section
  11.6 call the identity abandoned;
- rule 2 forbids exactly this combination for every later event: the
  authority keys are all zero if and only if the commitment is all zero.

Such an identity is born abandoned: it signs no credential that counts,
it can never rotate, and a contact that imported its card would tell its
user that an identity which never lived "was ended by its owner". Two
definitions of "abandoned" (zero authority keys; zero commitment) gave
different answers for it, which code that persists key states in Stage 3
would meet. No builder of the product or of the lab could make such an
inception, since an inception commits to a kit, and no vector used one.

## Decision

Section 16.2 rule 1 requires, in addition, "a commitment that is not all
zero". The clause is placed after the authority keys' own condition,
where the audit proposed it, so that "whose commitment" keeps naming the
commitment of the authority keys.

With this rule, for every key state of a valid log, these three hold
together or not at all: the head's authority keys are all zero; its
commitment is all zero; the identity is abandoned. The only way to reach
them is the abandonment of section 16.4.

## Consequences

- `KeyState::incept` refuses such an inception with
  `LogError::Abandonment`, and the key state holds the authority keys and
  the commitment together, so a state with one and not the other cannot
  be built.
- The lab's model of the log (`research/pq-lab/src/hybrid.rs`) refuses it
  too.
- No vector changes: no vector holds such an event. The vector files and
  their digests in `PROTOCOL.md` are unchanged.
- No legitimate identity is affected: every inception the product makes
  commits to a kit, a SHA-256 output.
- Experiment E1 of the audit is a permanent test of `monolith-identity`.
