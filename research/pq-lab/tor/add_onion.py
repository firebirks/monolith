"""Publishes an onion service for the probe through a Tor control socket.

Usage: add_onion.py <control-socket> <cookie-file> <target-port>
Prints the service ID. The service is detached, so it stays after this
script exits, and its key is discarded.
"""

import socket
import sys


def main():
    path, cookie, port = sys.argv[1], sys.argv[2], sys.argv[3]
    s = socket.socket(socket.AF_UNIX)
    s.connect(path)
    f = s.makefile("rwb")

    def command(line):
        f.write((line + "\r\n").encode())
        f.flush()
        lines = []
        while True:
            reply = f.readline().decode().rstrip("\r\n")
            lines.append(reply)
            if reply[3:4] == " ":
                break
        if not lines[-1].startswith("250"):
            sys.exit("control: " + " | ".join(lines))
        return lines

    with open(cookie, "rb") as c:
        command("AUTHENTICATE " + c.read().hex())
    for line in command("ADD_ONION NEW:ED25519-V3 Flags=Detach,DiscardPK Port=80,127.0.0.1:" + port):
        if line.startswith("250-ServiceID="):
            print(line.split("=", 1)[1])


if __name__ == "__main__":
    main()
