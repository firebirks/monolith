# Beta releases

How a beta of the desktop client is built, checked and handed to invited
testers. There is no public release, no installer and no updater; a beta
goes to people the maintainer chose, from the maintainer, and to no one
else.

## Versions

The workspace version in `Cargo.toml` is the version of every crate and of
the client: `0.1.0-beta.N`, raised by one for each beta handed out. The
archive scripts pass the commit they build from to the binary
(`MONOLITH_COMMIT`, twelve hex digits, with `-modified` when tracked files
differ from it); Settings > About shows "Version 0.1.0-beta.N, commit
<commit>." A build from a working tree shows the version alone. The
version and the commit identify a build; they prove nothing about who made
it (below).

## Building

From a clean checkout of the commit to release, with the toolchain of
`rust-toolchain.toml`:

| Platform | Command | Where |
| --- | --- | --- |
| Linux | `packaging/linux/build.sh` | Debian 12, x86_64: the binary needs the glibc of the build machine or newer (2.35 measured with a Debian 12 build); a build on Debian 13 needs 2.39 and does not start on Debian 12 |
| Windows | `pwsh packaging/windows/build.ps1` | Windows 10 or 11, x86_64, with the MSVC toolchain |

Each writes `target/package/monolith-desktop-<version>-<platform>.<ext>`
and its `.sha256`. The Windows script links the C runtime in and stops if
the binary still imports a C runtime DLL (`packaging/README.md`). Neither
script signs anything.

## Before handing a beta out

1. CI is green on the commit (fmt, clippy, tests on the pinned and the
   minimum toolchain, deny, audit, the fuzz build).
2. The tests ran on Windows on the same commit, the window code with its
   fixtures included: the CI job `test-windows`, or a run on a Windows
   machine.
3. Both archives were built from that commit, and Settings > About of each
   shows the version and the commit without `-modified`.
4. Each archive ran on a machine that never had a development toolchain:
   it starts, makes a profile, publishes an identity over the public Tor
   network, and exchanges messages with the other platform.
5. A private channel for vulnerability reports works (`SECURITY.md`).
6. The testers know how to tell the archives are the maintainer's (below),
   and have `docs/BETA_TESTING.md`: what to try, what to report, and what
   never to send.

## Telling an archive is the maintainer's

The `.sha256` file travels with the archive and detects corruption, not
substitution. Until a signing key exists, the maintainer sends each tester
the SHA-256 of each archive over a second channel the tester trusts, and
the tester compares it before the first run:

- Linux: `sha256sum monolith-desktop-<version>-linux-x86_64.tar.gz`
- Windows: `Get-FileHash monolith-desktop-<version>-windows-x86_64.zip`

The plan for later betas is a manifest (file names, sizes, SHA-256,
version, commit) signed with a key used for the beta only, made and kept
offline by the maintainer, whose fingerprint testers get on a second
channel (`STATUS.md` D2, D3). The binaries carry no Authenticode
signature; Windows may warn before running them.

## Updating and data

A beta is updated by hand: close Monolith, replace the program, start it.
The profile and the settings live outside the program's folder and stay.
A store or vault written by a newer build is refused by an older one, and
said to be from a newer version, nothing changed (`STORAGE.md` section
3.6); an older one is migrated when it is next written, with no way back.
A beta that changes a storage format says so in its notes. Nothing offers a
backup in the beta (`STATUS.md` D4, D16): the profile is the only copy of
the identities, and the client and the READMEs say so.

## What 0.1.0-beta.2 changes

- "Share my card" gives an invitation card: the card of an invitation
  of the identity labelled "My card", made the first time. It is revoked
  like any invitation, under Invitations in Settings > Identities; that
  changes neither the identity nor the contacts, and the next "Share my
  card" gives another card (`DESIGN_QUESTIONS.md` B-1).
- One card is enough. Alice adds Bob's card and writes to him; her
  contact request goes out with that first message, not before. Bob sees
  it under Requests and has to accept it before the conversation starts:
  until then Alice's messages wait on her side, and none reaches Bob.
- The card can be passed on. Anyone who has a copy can send a request,
  within the request mode of the identity (Invitations only by default;
  Nobody takes none) and the limits of `PROTOCOL.md` section 12: at most
  8 requests waiting through one invitation, 32 in all.
- A card saved with 0.1.0-beta.1 carries no invitation: someone who has
  only that card still needs the other side to add theirs too.
- No change of the protocol, the cryptography or the storage format: a
  profile of 0.1.0-beta.1 opens as it was, and the two versions talk to
  each other.

## Known limits of the beta

- No signed manifest yet; trust rests on the SHA-256 given separately.
- Not tried on a clean Windows machine with the static C runtime; not
  tried on Tails or Whonix.
- Messages arrive only while Monolith is open on both sides. A contact with
  nothing to send does not dial, so after a contact's long absence a
  waiting message can take up to 45 minutes to be retried; "Try now" in
  the conversation retries at once. After the local Tor's own absence
  (Tor Browser closed), the identity and the queue are back within about
  a minute and a half of Tor.
- A first dial to a contact can fail and succeed on the automatic retry
  ten seconds or so later (`CLEAN_MACHINE_RESULTS.md`, T-CLEAN-9 and 10).
- No passphrase change, no backup and restore, no rotation of the
  transport key from the client.
- Screen readers, right-to-left text and a message list reachable by
  keyboard are not supported yet (`STATUS.md` section 2, BL14 to BL17).
