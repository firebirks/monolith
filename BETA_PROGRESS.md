# Beta preparation

Work toward a first beta that two people can use: create a profile and an
identity, exchange cards, send each other messages over Tor, and get back
to work after a disconnection or a restart.

Branch `beta-preparation`, made from `phase-9-beta-readiness` at `cb6be71`.
Local commits only: nothing is pushed, merged, tagged or released without
the owner. The P9-S host toolkit (`tools/p9s`), its kit, ledger and state
are not touched, and no VM is used. This file is the log; it goes when the
beta is cut.

## What already works

Recorded in `docs/CLEAN_MACHINE_RESULTS.md` (T-CLEAN-2 to 14, Debian 12 and
Ubuntu 24.04 VMs over the public Tor network, the archive of `3777a27`):
profile and identity creation, the card exchange, messages both ways and
their acknowledgements, delivery once a recipient that was away comes back,
an outgoing queue that survives a reboot of the sender, and recovery after
the Tor service or Tor Browser stops and starts again, without restarting
Monolith. Windows: built, and run on the development machine only.

## Blockers for the beta

| # | Blocker | State |
| --- | --- | --- |
| 1 | The Windows program imports `VCRUNTIME140.dll`, which Windows does not include: it does not start where no other program installed the Visual C++ runtime | fixed in `d1ad68d` |
| 2 | A profile written by a newer build is called damaged, and the advice is to start a new profile | fixed in `5fe24ac` |
| 3 | The version is `0.0.0` and not shown; a tester cannot say which build they run | fixed in `2485cbd` |
| 4 | Core dumps on Linux can hold keys and message text | fixed in `9de7fdd` |
| 5 | A window that cannot open (no OpenGL 2.1) ends with exit code 1 and nothing else | fixed in `9de7fdd` on Linux (a line on stderr); Windows has no console: its README says what no window means |
| 6 | Nothing says how to point Monolith at Tor Browser on Linux, where to get Tor, or what Tor does not hide | fixed in `1d3884c` and the READMEs |
| 7 | Nothing says the profile is the only copy of the identities; the Windows README says to delete the data folder | fixed in `1d3884c` and the READMEs |
| 8 | A message to a contact that was away for an hour can wait up to 30 more minutes (45 with the jitter) after the contact is back, with no way to try again | eased in `e4629eb`: "Try now" retries at once; the automatic schedule is unchanged |
| 9 | Distribution: no update or uninstall text, no `uninstall.sh`, no release document, `SECURITY.md` stale | fixed in `ae75b62` (`docs/RELEASE.md`, both READMEs, `uninstall.sh`) |
| 10 | After Tor Browser stayed closed for an hour or more, the identity stayed unreachable ("Tor unavailable") and the queue unsent for up to 45 minutes after Tor was back, while "Check again" said Tor ran | fixed in `35f2b53` |
| 11 | On Linux the default is always the Tor service; with Tor Browser alone (Ubuntu U24 in T-CLEAN-5) Monolith said "Tor unavailable" until the user changed Settings > Tor and restarted | fixed in `2b45516` |
| 12 | A path pasted from Explorer's "Copy as path" keeps its quotes and is refused (card files, files to send, places to save, the Tor cookie) | fixed in `700d228` and `88f6f1b` |
| 13 | On Debian 12, an account outside the group `debian-tor` is told that Tor is not running while the Tor service runs: the system refuses it the control socket, and Monolith took that for a missing control port | fixed after `0217865` (`TorCheck::ControlDenied`) |
| 14 | "Share my card" gives a card without an invitation, which under the default request mode admits no request: two people have to import each other's cards, and the invitation that would have been enough is a separate action | fixed on the branch `beta-share-card-invitation` (`DESIGN_QUESTIONS.md` B-1) |

Blockers only the owner can lift: a private channel for vulnerability
reports (D17, the repository host's private reporting is off); the beta
signing key and the channel for its fingerprint (D3); a run of the beta
build on a clean Windows machine and over the public Tor network between
two platforms; the decision to publish.

## Log

- 2026-11-29: branch made; blockers listed from `STATUS.md` sections 3 to
  5 and the T-CLEAN records, checked against the code.
- 2026-11-29: `d1ad68d` links the C runtime into the Windows program
  (`build.ps1` sets `+crt-static` and stops if the binary still imports a
  C runtime DLL, `packaging/windows/check_imports.py`). The release binary
  of `cb6be71` imported `VCRUNTIME140.dll` and six `api-ms-win-crt-*`
  DLLs; the new one imports only DLLs of Windows itself, and its window
  opened on the development machine with a new profile folder.
- 2026-11-29: `5fe24ac`: a vault or store of a newer format or payload
  version is `OpenError::Newer`, said as a profile saved by a newer
  version, nothing changed; it was `Invalid`, said as damaged with the
  advice to start a new profile. Runtime test on disk for the vault and
  both stores (seen failing with `Invalid` first).
- 2026-11-29: `2485cbd`: version `0.1.0-beta.1`; About shows it with the
  commit the archive scripts pass (`MONOLITH_COMMIT`). Both lock files
  changed in the 13 and 7 version lines of the workspace crates only. The
  Windows archive `monolith-desktop-0.1.0-beta.1-windows-x86_64.zip` was
  built with `build.ps1`; its binary holds `2485cbd7bd13` and imports no C
  runtime DLL. `c04101b` formats the new test.
- 2026-11-29: `9de7fdd`: on Linux the client sets the core file limit to
  zero and the process not dumpable before any thread starts (`rustix`,
  already in the tree); a start that fails says why on stderr. Checked in
  WSL Debian 13: the new test passes; with no display the program prints
  the sentence and exits 1, writing nothing; under WSLg the window opens
  and renders with the setting in force.
- 2026-11-29: `1d3884c`: the welcome screen, Settings > Data and the
  failures of a profile that does not open say the profile is the only
  copy of the identities; the Tor details say how to point Monolith at
  another Tor, that a restart is needed, where Tor Browser comes from and
  what Tor does not hide.
- 2026-11-29: `e4629eb`: "Try now" on the notice of a waiting queue, while
  a next try is announced and Tor works. The runtime ends the delay the
  scheduler of that conversation waits out, once
  (`Runtime::deliver_now`); the attempt is the scheduler's own, with its
  events and the schedule after it. A core test with paused time: the peer
  back, no delivery within 60 s on its own, delivery within 60 s once
  asked (seen failing against a no-op first). The whole `monolith-core`
  suite passed on Windows after it.
- 2026-11-29: `700d228`: a typed path loses one pair of double quotes
  around it, as Explorer's "Copy as path" gives it: card files, files to
  send, places to save.
- 2026-11-29: `ae75b62`: `docs/RELEASE.md` (versions, building, checks
  before handing a beta out, how testers check an archive, updating, the
  limits of the beta); both READMEs say how to update and remove Monolith,
  that the profile is the only copy, how cards are exchanged and checked,
  and what Tor hides; `uninstall.sh` removes what `install.sh` installed
  and nothing else (tried in WSL with a scratch home); `SECURITY.md` no
  longer says design phase.
- 2026-11-30: the first Linux run of the whole workspace (WSL Debian 13,
  as CI runs it) found the new test of `5fe24ac` failing there: the test
  made the profile folder itself, open to others, and Monolith refused it
  as it should. `2113ad8` lets Monolith make it. The same run: fmt and
  clippy clean, `cargo +1.85.1 check` clean, and
  `packaging/linux/build.sh` built
  `monolith-desktop-0.1.0-beta.1-linux-x86_64.tar.gz` (sha256
  `ce0872f5...`) with `uninstall.sh` in it.
- 2026-11-30: `35f2b53`: an attempt that reaches only the local Tor, to
  publish a service again or a dial that the SOCKS endpoint did not take,
  is followed by delays bounded by `LOCAL_TOR_RETRY_MAX` (60 s) instead of
  30 min; dials that reached the network keep the 30 min bound, and the
  schedule of a contact is not advanced by local failures. Two core tests
  with paused time, both seen failing first: three hours without Tor, then
  the service back within 90 s; two hours without the SOCKS endpoint, then
  the queue delivered within 90 s. T-CLEAN-13 and 14 had measured 65 to
  100 s after a seven-minute outage; the bound mattered only for long
  ones.
- 2026-11-30: `0e5e83d`: with the SOCKS port closed, as Tor Browser keeps
  it until it is connected, the Tor details ask to press Connect in Tor
  Browser.
- 2026-11-30: second Linux run of the whole workspace at `0e5e83d` (WSL
  Debian 13, `--no-fail-fast`): 86 test binaries, all passed; clippy, fmt
  and `cargo +1.85.1 check --workspace --all-targets` clean.
- 2026-11-30: on Linux, Tor Browser is the default Tor on a first start
  when it is in `~/tor-browser` (or where torbrowser-launcher puts it) and
  no Tor service runs (`/run/tor` missing); never on Tails or Whonix. Unit
  test on scratch folders (runs on Windows too); desktop clippy and tests
  on Linux. `2b45516`.
- 2026-11-30: `88f6f1b`: the cookie path of the Tor settings loses the
  quotes of "Copy as path" too.
- 2026-11-30: final checks at `88f6f1b` (below), and the Windows archive
  built again from it: `monolith-desktop-0.1.0-beta.1-windows-x86_64.zip`,
  sha256 `cc641f8de3a4b4648bfc4555a02ab4bf529b5221a32486b4463c49be0165ab47`;
  its binary holds `88f6f1ba2ef6` (no `-modified`), imports no C runtime
  DLL, and opened its window on the development machine.
- 2026-11-30: `94b9cd6`: `docs/BETA_TESTING.md`, one page for testers:
  what to try (the seven steps of two people over Tor), what to report,
  and what never to send.
- 2026-11-30: the private Tor network test (`tests/tor-network/two-node.sh`,
  all steps, 1 to 32) passed on `5e3c128` (code of `88f6f1b`): exit 0, 95
  checks, 2026-11-29T23:47:36Z to 2026-11-30T00:24:02Z, in the image
  `monolith-verify:phase7` (Debian 12, Rust 1.95.0, Tor 0.4.9.13,
  Chutney; three authorities, five relays, two clients, no public relay).
  Real Tor processes and onion services between two Monolith nodes: a
  message queued while the recipient was away delivered 45 s after it came
  back; the recipient killed before its acknowledgement, the message
  stored once; the sender killed with a message queued, delivered 9 s
  after it started again; Tor of the sender restarted, the service
  published again and the queue delivered 12 s after; two desktop clients
  of the candidate, driven through the window code, made profiles and
  identities, saw "Tor connected", exchanged an invitation card and a
  request, and each showed its message Delivered and the other's
  Received; files with crashes, cuts and a Tor restart arrived whole; a
  peer of `phase-7-complete` still chatted; every node run under strace
  used loopback and Unix sockets only, no DNS, no UDP. Output in
  `D:\Monolith-P9S\evidence\BETA-PRIVATE-TOR-NETWORK\` (SUMMARY.txt,
  two-node.log sha256 `99807c9f...6dc05`, SHA256SUMS).
- 2026-11-30: pushed. CI found the fuzz target `ui_model_sequence` without
  `Command::DeliverNow` (`a6a85c2`) and RUSTSEC-2026-0620 against
  curve25519-dalek 5.0.0 (`0217865`: 5.1.0 in both lock files). CI run
  46393501228 passed 12/12 on its second attempt (the first lost M03 of the
  P9-S toolkit, shard 1, as before), and the private Tor network test
  passed again on `0217865` (95 checks).
- 2026-11-30: a report from Debian 12: the Tor service ran, SOCKS answered
  on 9050, and Monolith said Tor was not running. Reproduced in a Debian 12
  container with the `tor` package of the archive (0.4.9.11) started as
  `tor@default.service` starts it: an account outside `debian-tor` gets
  EACCES on `/run/tor/control`, which `ControlConnection::open_inner` took
  for `ControlUnavailable`, said as "Tor is not running" (`NoControl`); a
  cookie file it may not read was said as a refused authentication. Now
  either is `TorError::ControlDenied`, `ControlStatus::Denied` and
  `TorCheck::ControlDenied`: the Tor details say the account may not use
  the control port, offer Tor Browser, and name the group `debian-tor` as
  an administrator's choice that gives full control of the Tor service.
  Nothing else changes: no new connection, and the SOCKS endpoint is still
  used only once the control endpoint lists it. Tests: a control socket
  and a cookie file the account may not open (not run as root), the core
  mapping, the words of the Tor details. The Linux README says the same.
  `docs/RELEASE.md` names Debian 12 as the build system of the Linux
  archive, and `build.ps1` ends the `.sha256` line with LF.

- 2026-12-01: branch `beta-share-card-invitation`, from `82a9495`, local
  commits only (`DESIGN_QUESTIONS.md` B-1, decided by the owner). "Share
  my card" gives the card of an invitation labelled "My card", made the
  first time and again after a revocation; under Invitations only, whoever
  gets that card can send a request, and the user accepts it without
  importing a card. `3168dd9`: `LocalIdentity::labelled_invitation` looks
  the label up and makes the invitation in one step under the lock of the
  active set; a test of two calls whose writes are held makes one
  invitation (seen failing against a lookup of durable members only), and
  the invitation is found again after a restart and made anew after a
  revocation; a full set gives `Full`. `442d5a4`: the bridge answers
  `OwnCard` with that card; the dialogs say that anyone who gets it can
  ask until "My card" is revoked under Invitations; a card that is not an
  invitation still says that the other side must add the user's card.
  `82e3c1e`: accepting a request through "My card" offers no revocation
  (seen failing first). `46435df`: in `tor_smoke` B hands A the card of
  "Share my card" and A never hands its own. `3560d42`: the READMEs,
  `DESKTOP.md` and `BETA_TESTING.md` no longer ask for the mutual
  exchange, and say that a request leaves with the first message. No
  change of the wire, the handshake, the limits, the vault format or the
  scheduler.
- 2026-12-01: checks of that branch on Debian 12 (Rust 1.95.0): fmt,
  clippy on all targets with `-D warnings`; the tests of
  `monolith-desktop`, `monolith-ui` with `fixtures` (80 views),
  `monolith-ui-model`, `monolith-runtime`, `monolith-cli`, and of
  `monolith-core` those that make invitations (`invitations`,
  `front_end`, `identities`, `observability`, `store`): all passed.
  `tor_smoke` on the in-memory Tor passed. Step 21 of
  `tests/tor-network/two-node.sh` (its setup and step 21 only, the lines
  of the script unchanged but for `root`) passed on a private Chutney
  network (Chutney `ae3a33c`, Tor 0.4.9.11 of Debian, three authorities,
  five relays, two clients), 2026-12-01T10:10Z to 10:12Z: B's request
  from A arrived 14.7 s after A wrote, A's message Delivered in 15 s, the
  answer Received; both clients used loopback and Unix sockets only, no
  DNS. The host has IPv6 off on its loopback, where the torrc of Chutney
  binds a control port, so the run was made in a network namespace of the
  user (`unshare -rn`) with only a loopback, IPv6 on; nothing of the host
  was changed. Not run: the other steps of that test, the whole
  workspace, Rust 1.85.1, Windows.
- 2026-12-01: `8d92c3a` pins which invitation the shared card takes when
  the user made some labelled "My card" before: the oldest, with its
  capability, quota and revocation; the next once it is revoked; a new
  one only when none is left. No change of behaviour; the documents and
  the caption of the list say "another" instead of "a new one". Checks at
  `8d92c3a` on Debian 12: `cargo test --workspace --locked --no-fail-fast
  --features monolith-ui/fixtures`, 86 binaries, 1466 passed, 0 failed, 3
  ignored (the two Tor network tests and the KDF measurement); Rust
  1.85.1, `check --workspace --all-targets` clean and `test --workspace`
  86 binaries, 1362 passed, 0 failed, 3 ignored; fmt; clippy with `-D
  warnings` on all targets, with and without the fixtures, for Linux and
  for `x86_64-pc-windows-msvc` (compiled, not run); the fuzz targets
  checked with `--cfg fuzzing` as CI does. The branch changes nothing in
  `monolith-storage`, `monolith-protocol`, `monolith-session`,
  `monolith-identity`, `monolith-tor`, the persistence, contact store and
  link of `monolith-core`, or a manifest or lock file. Not run: the tests
  on Windows (no Windows machine here).
- 2026-12-01: static, read-only audit of `778e98b` in five areas:
  cryptography and the session handshake; wire format, parsing and
  resource limits; storage and crash recovery; Tor, delivery and file
  transfer; the application layer, the desktop client and the shared card
  change. No critical, high or medium finding. Two low findings, confirmed
  on the code and moved to the backlog (the Tor SOCKS proof race and the
  profile created beside an old message store). A user-made invitation
  labelled "My card" taken as the shared card is the behaviour of
  `8d92c3a`. `docs/STORAGE.md` 3.6 now says to move the profile folder,
  not the vault file alone. No code changed.
- 2026-12-02: Settings > Identities offers two request modes, "Card or
  invitation" and "Nobody", and the line under them says what the mode
  in force does (`DESIGN_QUESTIONS.md` B-2). Since the shared card
  carries an invitation, "Anyone with my card" read as the same choice as
  "Invitations only"; the open mode is now offered, as "Anyone" with its
  own line, only while an identity is set to it from the command line.
  The core, the runtime and the CLI are unchanged. New view tests: the
  line follows the mode in force under each of the three, and "Anyone" is
  offered only to an identity set to it, side by side and in the menu of a
  zoomed narrow window. Checks on Windows: `cargo test -p monolith-ui
  --features fixtures`, 6 binaries, 132 passed, 0 failed; clippy with `-D
  warnings` on all targets of `monolith-ui`, with and without the
  fixtures, and of `monolith-desktop`; fmt.
- 2026-12-02: CI run 46707927915 (`2336b27`) failed `deny` and `audit`
  on RUSTSEC-2026-0626, published 2026-12-01: in `snow` 0.10.0 the
  rollback of a failed handshake message does not restore the cipher key
  and nonce. Monolith drops the handshake state on its first error and
  never uses it again, so the flaw is not reached; the fixed 0.10
  releases need Rust 1.87. The advisory is ignored in `deny.toml` and
  `.cargo/audit.toml`, with its reason in `docs/DEPENDENCIES.md` section
  3, for review on 2027-01-15, as RUSTSEC-2026-0385 was. No code or lock
  file changed. `cargo deny check` and `cargo audit` pass locally.

## Verification

At `88f6f1b` (the later commits have their checks in the log):

- Windows 11 (the development machine): `cargo test --workspace --locked
  --no-fail-fast`, 86 test binaries, 1370 tests passed, none failed;
  `cargo fmt --check`; `cargo clippy --workspace --all-targets -D
  warnings`, and for `monolith-ui` with `fixtures`, whose tests (79 views)
  also passed.
- Linux, WSL Debian 13: fmt, clippy, `cargo +1.85.1 check --workspace
  --all-targets`, and the tests of `monolith-core`, `monolith-runtime`,
  `monolith-desktop`, `monolith-ui` and `monolith-ui-model` (43 binaries,
  all passed). The whole workspace passed there at `0e5e83d` (86
  binaries); the later commits touch the desktop crate and the Linux
  README only.
- Earlier, in WSL: the core dump test, a start without a display (the
  sentence on stderr, exit 1, nothing written), the window under WSLg with
  core dumps off, `install.sh` and `uninstall.sh` in a scratch home, and
  `packaging/linux/build.sh`.

- The private Tor network test, all its steps, on the candidate: passed
  (log entry of 2026-11-30 above). It runs real Tor and real onion
  services on a network of its own; the two users there are two Monolith
  nodes and two desktop clients of the candidate.

Not run: anything over the public Tor network, a clean Windows machine,
Tails and Whonix. The public-network
records of T-CLEAN-8 to 14 are of the archive of `3777a27`.

## Backlog (not blocking the beta)

- The close warning counts undelivered messages, not running transfers;
  a transfer resumes after a restart, so nothing is lost.
- A start that fails on Windows shows nothing (no console); D14 proposes
  the README only.
- No passphrase change, backup, restore or key rotation in the client
  (`STATUS.md` D4, D5, D7, D16).
- CI runs `cargo test --workspace` without the feature `fixtures`, so the
  tests of `monolith-ui` in `tests/views.rs`, `layout.rs`, `keyboard.rs`
  and `idle.rs` never run there; they run with `cargo test -p monolith-ui
  --features fixtures`.
- Under `SocksProof::ControlListeners`, a dial that waits for the SOCKS
  proof returns `SocksUnavailable` when another dial failed while that
  proof was being made (`monolith-tor/src/system.rs`, `prove_socks`): the
  failure makes the new proof stale before the waiting dial checks it.
  That delivery waits 10 to 60 s and shows Tor as the reason; nothing is
  sent to an unproven endpoint and the next attempt makes a proof again.
  Test: a control endpoint that delays `GETINFO net/listeners/socks`, one
  dial proving, one waiting, a third failing in between; the waiting dial
  must make its own proof.
- `Installation::create` writes `vault` before it creates `messages`.
  When a `messages` file of an older profile is still in the folder, the
  creation fails with `Exists` and leaves the new `vault`, which then opens
  as `MessageStoreChanged`. Reached only by moving `vault` alone out of a
  profile folder; the client's own words say to move the folder. Test: a
  directory holding a `messages` file of another key; `create` must fail
  without leaving `vault`, or the open must not report a damaged store.
