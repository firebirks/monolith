Monolith desktop client for Windows
===================================

Monolith sends private messages over Tor. There are no servers and no
accounts. This folder holds the desktop client:

  monolith-desktop.exe    the program
  LICENSE, licenses\      the licence of Monolith and of the fonts and icons
  THIRD-PARTY-NOTICES.txt the licences and notices of the code of others in
                          the program

This is a beta. Settings > About shows its version and the commit it was
built from; give both when you report a problem. The program is not signed,
so Windows may warn before it runs it the first time.

Running
-------

Run monolith-desktop.exe. It needs Windows 10 or 11 (64-bit) and a graphics
driver with OpenGL 2.1; no runtime or other program has to be installed
first, and nothing is installed. If no window appears, the graphics driver
does not offer OpenGL 2.1, as in many virtual machines without 3D
acceleration.

Tor
---

Monolith does not include Tor and never connects without it. It uses a Tor
that runs on this computer:

- Tor Browser (from torproject.org), while it runs and is connected. These
  are the default settings of Monolith: SOCKS 127.0.0.1:9150, control
  127.0.0.1:9151, and the cookie file in the Tor Browser folder, by default
  %USERPROFILE%\Desktop\Tor Browser\Browser\TorBrowser\Data\Tor\control_auth_cookie,
  or under %USERPROFILE%\OneDrive\Desktop\Tor Browser when OneDrive backs
  up the desktop and Tor Browser is there.
  If Tor Browser is somewhere else, set the path in Settings > Tor.
  Keep Tor Browser open while Monolith runs. While it is closed, messages
  wait, and Monolith sends them after Tor Browser is open again.
- The Tor Expert Bundle, run with a torrc that has
      ControlPort 9051
      CookieAuthentication 1
  In Settings > Tor choose "Tor Expert Bundle"; the cookie is in its data
  folder, by default %APPDATA%\tor\control_auth_cookie.

The settings take effect when Monolith starts again. Settings > Tor shows
whether Tor answers.

Tor hides your IP address from your contacts, and whom you talk to from
your network. It does not hide that you use Tor, and whoever has your card
can tell when you are online.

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
  passphrase: %LOCALAPPDATA%\Monolith\Profile.
- The settings of the window (size, theme, Tor endpoints):
  %LOCALAPPDATA%\Monolith\desktop.conf.

The profile is the only copy of your identities. Nothing recovers it, or
a forgotten passphrase. On Windows, Monolith does not check who else may
read the profile folder; it relies on the permissions Windows gives the
user's own AppData folder. Monolith keeps no log, sends no telemetry and
checks for no updates. A card you save goes to your Downloads folder.

Updating
--------

Close Monolith, then replace this folder with the new one. The profile and
the settings are not in this folder and stay as they are. A profile saved
by a newer version cannot be opened by an older one.

Removing
--------

Delete this folder. The profile and the settings are not in it and stay:
delete %LOCALAPPDATA%\Monolith yourself only if you no longer want your
identities, contacts and messages. That cannot be undone.
