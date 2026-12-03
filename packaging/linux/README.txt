Monolith desktop client for Linux
=================================

Monolith sends private messages over Tor. There are no servers and no
accounts. This folder holds the desktop client:

  monolith-desktop    the program
  install.sh          installs it for you, without root
  uninstall.sh        removes what install.sh installed
  monolith.desktop    its entry for the application menu
  monolith.png        its icon
  LICENSE, licenses/  the licence of Monolith and of the fonts and icons
  THIRD-PARTY-NOTICES.txt
                      the licences and notices of the code of others in
                      the program

This is a beta. Settings > About shows its version and the commit it was
built from; give both when you report a problem.

Running
-------

Run ./monolith-desktop from this folder, or run ./install.sh once to put it
in ~/.local/bin and in the application menu.

It needs a graphical session (X11 or Wayland) with OpenGL 2.1 or OpenGL ES
2.0, as Mesa provides, and libxkbcommon. Nothing else is needed: the fonts
are part of the program. For Chinese, Japanese, Korean and some other
scripts it also uses DejaVu Sans and Noto Sans CJK if they are installed.
If the window cannot open, the program says why on the terminal it was
started from and exits.

Tor
---

Monolith does not include Tor and never connects without it. It uses the
Tor your system runs:

- The Tor service of Debian, Ubuntu and similar systems (package "tor"):
  SOCKS on 127.0.0.1:9050, control on the socket /run/tor/control, cookie
  /run/tor/control.authcookie. Only members of the group debian-tor may
  use the socket and read the cookie; otherwise Monolith says this account
  may not use the control port of Tor. Joining the group is optional and
  needs an administrator: sudo adduser "$USER" debian-tor, then log in
  again. Every program of a member has full control of the Tor service.
  Tor Browser, below, needs no group.
- Tor Browser (from torproject.org), while it runs and is connected.
  Monolith uses it on its first start when it finds it in ~/tor-browser,
  or where torbrowser-launcher puts it, and no Tor service runs; otherwise
  in Settings > Tor press "Tor Browser" and check the path of the cookie
  file, which is in the Tor Browser folder, under
  Browser/TorBrowser/Data/Tor/control_auth_cookie; then Save, and close and
  open Monolith again. Keep Tor Browser open while Monolith runs. While it
  is closed, messages wait, and Monolith sends them once it is back.

The settings take effect when Monolith starts again. Settings > Tor shows
whether Tor answers.

Tor hides your IP address from your contacts, and whom you talk to from
your network. It does not hide that you use Tor, and whoever has your card
can tell when you are online.

On Tails, Monolith uses the Tor of Tails and has no Tor settings. Tails
lets it in only from /usr/bin/monolith-desktop and with its profile for
the control port filter, the file integrations/tails/onion-grater/
monolith.yml of the Monolith source. Both are gone when Tails shuts down.
In each session, with an administration password set at the Welcome
Screen:

    sudo install -m 0755 monolith-desktop /usr/bin/monolith-desktop
    sudo install -m 0644 monolith.yml /etc/onion-grater.d/monolith.yml

Whonix needs a filter as well (the folder integrations/whonix of the
Monolith source) and has not been tried with this beta.

Contacts
--------

There is no directory. Save your card ("Share my card") and give it to
the other person over a channel you both trust. They add it with "Add
contact" and write to you: their contact request goes out with that first
message, not before. You see it under Requests and accept, decline or
block it; once you accept, messages go both ways. They do not need to send
you their card.

For someone you may want to stop on their own, use "Invite" instead: an
invitation works like your card, and revoking it leaves your card and your
other invitations working.

Anyone who gets your card, also from someone you gave it to, can send you
a request. To stop that, revoke "My card" under Invitations in Settings >
Identities; your identity and your contacts stay as they are, and "Share
my card" then gives a different card.

Anyone who can change a card on its way can put their own in its place:
compare the fingerprint shown in the request, or in the contact's details,
with the one your contact sees in Settings > Identities, over a channel
you trust. Messages arrive only while Monolith is open on both sides;
until then they wait, and Monolith tries again on its own. When you know
your contact is back, "Try now" in the conversation tries at once.

Your data
---------

- Your profile (identities, contacts, messages), encrypted under your
  passphrase: ~/.local/share/monolith (or $XDG_DATA_HOME/monolith).
- The settings of the window (size, theme, Tor endpoints):
  ~/.config/monolith/desktop.conf.

The profile is the only copy of your identities. Nothing recovers it, or
a forgotten passphrase. Monolith keeps no log, sends no telemetry and checks
for no updates. A card you save goes to your Downloads folder.

Updating
--------

Close Monolith, unpack the new archive, and run its ./install.sh, or run
the new program from its folder. The profile and the settings stay as they
are. A profile saved by a newer version cannot be opened by an older one.

Removing
--------

Run ./uninstall.sh, or delete the program if you never installed it. Your
profile and settings are not removed: delete them yourself only if you no
longer want your identities, contacts and messages. That cannot be undone.
