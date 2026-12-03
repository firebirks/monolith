#!/bin/sh
# Builds the Linux archive of the desktop client (packaging/README.md): the
# release binary, its desktop entry, its icon, an installer for the user's
# home, the licences and the notices of the crates in the binary, in one
# tar.gz that unpacks into a folder of its own. Run it from anywhere in the
# repository; it needs git, cargo, Python 3, GNU tar and sha256sum. It
# writes to target/package/.
set -eu

root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
cd "$root"
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)
name="monolith-desktop-$version-linux-$(uname -m)"
out="target/package/$name"
rm -rf "$out" "target/package/$name.tar.gz" "target/package/$name.tar.gz.sha256"
mkdir -p "$out/licenses"

# The commit the archive is made from, shown in Settings > About; marked
# when tracked files differ from it.
commit=$(git rev-parse --short=12 HEAD)
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
    commit="$commit-modified"
fi
export MONOLITH_COMMIT="$commit"

# No symbols in the binary; nothing else differs from a release build.
CARGO_PROFILE_RELEASE_STRIP=symbols cargo build --release --locked -p monolith-desktop
cargo run --release --locked --quiet -p monolith-desktop --example icon -- "$out/monolith.png" 256
# Where cargo built it, CARGO_TARGET_DIR included.
built=$(cargo metadata --format-version 1 --no-deps --locked |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')
host=$(rustc -vV | sed -n 's/^host: //p')

cp "$built/release/monolith-desktop" "$out/"
cp packaging/linux/monolith.desktop packaging/linux/install.sh packaging/linux/uninstall.sh "$out/"
cp packaging/linux/README.txt "$out/"
# The onion-grater profile, which Tails needs (README.txt).
cp integrations/tails/onion-grater/monolith.yml "$out/"
cp LICENSE "$out/"
cp crates/monolith-ui-kit/assets/licenses/* "$out/licenses/"
python3 packaging/notices.py "$host" "$out/THIRD-PARTY-NOTICES.txt"
chmod 0755 "$out/monolith-desktop" "$out/install.sh" "$out/uninstall.sh"
chmod 0644 "$out/monolith.png" "$out/monolith.desktop" "$out/README.txt" "$out/monolith.yml" \
    "$out/LICENSE" \
    "$out/THIRD-PARTY-NOTICES.txt" "$out"/licenses/*

# The same files give the same archive: names sorted, no owner, the time of
# the commit.
stamp=$(git log -1 --format=%ct)
tar -C target/package --sort=name --owner=0 --group=0 --numeric-owner \
    --mtime="@$stamp" -czf "target/package/$name.tar.gz" "$name"
(cd target/package && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")
cat "target/package/$name.tar.gz.sha256"
