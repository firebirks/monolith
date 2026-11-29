#!/bin/sh
# Removes what install.sh installed for the current user: the program in
# ~/.local/bin, its icon and its desktop entry, and nothing else. The profile
# and the settings stay: the profile holds the only copy of your identities,
# contacts and messages (README.txt). Close Monolith first.
set -eu

data="${XDG_DATA_HOME:-$HOME/.local/share}"
for file in \
    "$HOME/.local/bin/monolith-desktop" \
    "$data/applications/monolith.desktop" \
    "$data/icons/hicolor/256x256/apps/monolith.png"; do
    if [ -e "$file" ] || [ -L "$file" ]; then
        rm -f "$file"
        echo "Removed $file"
    fi
done

echo "Not removed, your profile and settings:"
echo "  $data/monolith"
echo "  ${XDG_CONFIG_HOME:-$HOME/.config}/monolith/desktop.conf"
echo "The profile is the only copy of your identities. Delete it yourself only"
echo "if you no longer want them; that cannot be undone."
