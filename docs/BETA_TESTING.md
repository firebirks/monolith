# Testing the beta

For the people the maintainer invited. Two of you, each on your own
computer, each with Tor Browser (or the Tor service on Linux), and a
channel you already trust to send each other a small file and to compare
a few characters (in person, a call, a messenger you use).

Before the first run, compare the SHA-256 of the archive with the one the
maintainer sent you separately (`docs/RELEASE.md`). Use test identities
only: nothing here has been audited.

## What to try

1. Start Monolith, create a profile with a passphrase, then an identity
   with Tor Browser connected. The bar says "Tor connected".
2. One of you, A, uses "Share my card", saves it and sends the file to
   B. B adds it with "Add contact" and writes a message: the contact
   request goes out with that first message, not before. B does not send
   a card back.
3. A sees the request under Requests. Before accepting, A compares the
   fingerprint in the request with the one B reads in Settings >
   Identities, over your trusted channel; B compares the one in A's
   contact details in the same way. A accepts; B's message arrives, and
   from then on messages go both ways. Each shows Delivered once the
   other side stored it.
4. One of you closes Monolith; the other sends a message. It waits. Start
   Monolith again: the message arrives on its own; "Try now" in the
   sender's conversation makes it go at once.
5. Close Monolith with a message waiting, restart the computer, start
   Monolith: the message is still there and is delivered.
6. Close Tor Browser for a while with Monolith open, then open and connect
   it again: within about a minute and a half the bar says "Tor connected"
   again and waiting messages go out.
7. Optional: send a file (up to 256 MiB) and save it where you choose.
8. Optional: A revokes "My card" under Invitations in Settings >
   Identities. The contact with B stays and messages still go both ways;
   "Share my card" now gives a different card.

## What to report

To the maintainer, privately:

- the version and commit from Settings > About, your system (Windows 10 or
  11, or the Linux distribution and version) and which Tor you use;
- what you did, what you expected, and what Monolith said, word for word,
  or a screenshot of the window;
- the time it happened, roughly.

Do not send your passphrase, your profile folder, your settings file,
anyone's card, or a crash dump. Report anything that looks like a security
problem privately, never in a public issue (`SECURITY.md`).

## Known limits

See `docs/RELEASE.md`, "Known limits of the beta". In short: messages
arrive only while both sides run Monolith; the profile is the only copy of
your identities and there is no backup yet; Windows may warn that the
program is not signed.
