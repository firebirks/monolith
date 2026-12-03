# Tails integration

Files for running Monolith on Tails. The design is in
`docs/PLATFORM_TAILS.md`.

| File | Installed as | Purpose |
| --- | --- | --- |
| `onion-grater/monolith.yml` | `/etc/onion-grater.d/monolith.yml` | Control port filter profile |

Status: draft. Checked on Tails 7.18 with the desktop client
(`docs/PLATFORM_TAILS.md` section 3.5).

Installing the profile needs an administration password, which has to be set
at the Welcome Screen. The installation does not survive a reboot.

    sudo install -m 0755 monolith-desktop /usr/bin/monolith-desktop
    sudo install -m 0644 onion-grater/monolith.yml /etc/onion-grater.d/monolith.yml

The command-line client is installed the same way, as `/usr/bin/monolith`.
The profile matches the executable paths `/usr/bin/monolith-desktop` and
`/usr/bin/monolith` and the user `amnesia`. A binary at another path is
refused by the filter.
