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
| 11 | On Linux the default is always the Tor service; with Tor Browser alone (Ubuntu U24 in T-CLEAN-5) Monolith said "Tor unavailable" until the user changed Settings > Tor and restarted | fixed in `2b45516` |
| 10 | After Tor Browser stayed closed for an hour or more, the identity stayed unreachable ("Tor unavailable") and the queue unsent for up to 45 minutes after Tor was back, while "Check again" said Tor ran | fixed in `35f2b53` |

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
  on Linux.

## Verification so far

Linux (WSL Debian 13), the whole workspace at `0e5e83d` as CI runs it:
fmt, clippy, `cargo test --workspace` (86 binaries, all passed), and
`cargo +1.85.1 check`; the desktop crate again with the Linux Tor
Browser default. On Windows (the development machine), after the code
changes:
`cargo fmt --check`; `cargo clippy --workspace --all-targets -D warnings`
and the same for `monolith-ui` with `fixtures`; the tests of
`monolith-core` (all), `monolith-runtime`, `monolith-desktop`,
`monolith-ui-model` and `monolith-ui` with `fixtures`. In WSL Debian 13:
the core dump test, the start without a display, the window under WSLg,
`install.sh` and `uninstall.sh`. Not run here: the rest of the workspace
tests on Linux and on the minimum toolchain (CI does both), the private
Tor network (`tests/tor-network`, Docker), and anything over the public
Tor network.

## Backlog (not blocking the beta)

- The close warning counts undelivered messages, not running transfers;
  a transfer resumes after a restart, so nothing is lost.
- A start that fails on Windows shows nothing (no console); D14 proposes
  the README only.
- No passphrase change, backup, restore or key rotation in the client
  (`STATUS.md` D4, D5, D7, D16).
