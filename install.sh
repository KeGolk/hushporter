#!/bin/sh
# Builds Hushporter, signs it with your local signing identity (created on first install), hands the vault over from
# the installed build (the keychain ties items to a build's code hash), and installs it root-owned so no script running
# as you can swap it. Each sudo below asks through Hushporter's own panel.
#
# Upgrading from askpass 0.2 (askpass-vault): that build hands its vault only to a build with its own identifier, so a
# bridge build signed with the old identifier takes the vault first, gets installed, and hands it to the real one.
# That is two sudo panels instead of one, once.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
dest=/usr/local/libexec/hushporter
legacy=/usr/local/libexec/askpass/askpass-vault
agent="$HOME/Library/LaunchAgents/hushporter.app.plist"

# zxcvbn 4.4.2 (MIT) and its licence go in by hash. The helper also pins zxcvbn.js at run time (Strength.sha256).
pinned() {
  got=$(shasum -a 256 "$here/native/Resources/$1" | cut -d' ' -f1)
  [ "$got" = "$2" ] || { echo "install.sh: native/Resources/$1 is not the pinned file (sha256 $got); refusing to install" >&2; exit 1; }
}
pinned zxcvbn.js f42c651f40506acb6b662490f338dd47a5951d3312039c4ab8fe5090484f351a
pinned zxcvbn-LICENSE.txt 8fd6c9ffe44291acd207a4d3cf7d6db5ac05f585ee1cf45db9fc6b153b08990f

id=${HUSHPORTER_SIGN_ID:-}
if [ -z "$id" ]; then
  for c in "Hushporter local signing" "askpass-vault local signing"; do
    if security find-certificate -c "$c" >/dev/null 2>&1; then id=$c; break; fi
  done
fi
if [ -z "$id" ]; then
  "$here/scripts/make-signing-identity.sh" "Hushporter local signing"
  id="Hushporter local signing"
fi

cd "$here/native"
swift build -c release
built="$here/native/.build/release/hushporter"
# The swap proxy `hushporter gate` starts. Release compiles out its test upstream.
(cd "$here/egress" && swift build -c release --product hushporter-gate)
# The MCP server agents launch (Claude Code, Codex, Cursor); it talks only to the gate and the broker.
(cd "$here/mcp" && swift build -c release --product hushporter-mcp)
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

# Hardened runtime: no injected libraries, no debugger attach.
sign() { mkdir -p "$(dirname "$2")"; cp "${3:-$built}" "$2"; codesign -s "$id" -f -o runtime --identifier "$1" "$2"; }
# The mod ships with the binary it calls: a root-owned copy of its files, so a session loads the released mod, never
# the working tree (2026-10-28: a mod from the working tree called a command the installed helper lacked, and every
# tool in every session broke).
mod="$dest/mod"
stagemod() {
  mkdir -p "$stage/mod/.claude-plugin" "$stage/mod/hooks" "$stage/mod/types"
  cp "$here/.claude-plugin/plugin.json" "$here/.claude-plugin/marketplace.json" "$stage/mod/.claude-plugin/"
  cp "$here/hooks/hooks.json" "$here/hooks/register.tsx" "$stage/mod/hooks/"
  cp "$here/types/index.d.ts" "$stage/mod/types/"
  # H2: Chrome loads the extension from a root-owned copy, so a script cannot rewrite what fills your passwords.
  mkdir -p "$stage/browser"
  cp -R "$here/browser/chrome" "$stage/browser/chrome"
}
# --- rt03 begin (native/Tests/VaultCoreTests/InstallerTests.swift runs these functions by extracting them)
# RT-03: who may answer sudo's password prompt. Only an installed build nothing running as you could have replaced:
# a regular file owned by root, every folder above it owned by root, none of them group or world writable, and a
# valid signature. A first install, or any doubt, gets plain sudo, which asks in this terminal. Never a file in $stage:
# any program running as you can write there.
trusted_askpass() {
  f=$1
  [ -f "$f" ] && [ ! -L "$f" ] || return 1
  d=$f
  while [ -n "$d" ] && [ "$d" != / ]; do
    [ ! -L "$d" ] || return 1
    o=$(stat -f '%Su' "$d") && m=$(stat -f '%Lp' "$d") || return 1
    [ "$o" = root ] || return 1
    case "$m" in *[2367]? | *[2367]) return 1 ;; esac
    d=$(dirname "$d")
  done
  codesign --verify --strict "$f" >/dev/null 2>&1
}
# sudo with the installed build's panel when it is trusted, else in this terminal.
rsudo() {
  for a in "$dest/hushporter" "$legacy"; do
    if trusted_askpass "$a"; then SUDO_ASKPASS="$a" DISPLAY="${DISPLAY:-:0}" sudo -A "$@"; return; fi
  done
  sudo "$@"
}

# RT-03: the hashes of the signed files are taken right after signing, before any panel waits, and travel to root on
# sudo's stdin. Root copies $stage into a folder only root can write and keeps the copy only if every file in it
# matches those hashes (and nothing else is there): a file swapped while the panel waited aborts the install. The
# handover and the install both use that copy, never $stage again. The record is root's, 0400.
rdir=""
record() {
  expected=$(cd "$stage" && find . -type f | LC_ALL=C sort | while IFS= read -r f; do shasum -a 256 "$f"; done)
  [ -n "$expected" ] || { echo "install.sh: nothing staged" >&2; exit 1; }
  rdir=$(printf '%s\n' "$expected" | rsudo sh -c "
    set -eu
    r=\$(mktemp -d /private/var/tmp/hushporter-install.XXXXXX)
    chown root:wheel \"\$r\" && chmod 700 \"\$r\"
    cat > \"\$r/EXPECTED\"
    cp -R '$stage/.' \"\$r/\"
    bad() { rm -rf \"\$r\"; echo \"install.sh: \$1; nothing was installed\" >&2; exit 1; }
    [ -z \"\$(find \"\$r\" -type l)\" ] || bad 'a staged file is a link'
    [ \"\$(cd \"\$r\" && find . -type f ! -name EXPECTED | wc -l | tr -d ' ')\" = \"\$(wc -l < \"\$r/EXPECTED\" | tr -d ' ')\" ] || bad 'the staged files changed before sudo'
    (cd \"\$r\" && shasum -a 256 -c EXPECTED >/dev/null 2>&1) || bad 'a staged file changed before sudo'
    [ \"\$(shasum -a 256 \"\$r/zxcvbn.js\" | cut -d' ' -f1)\" = f42c651f40506acb6b662490f338dd47a5951d3312039c4ab8fe5090484f351a ] || bad 'zxcvbn.js is not the pinned file'
    [ \"\$(shasum -a 256 \"\$r/zxcvbn-LICENSE.txt\" | cut -d' ' -f1)\" = 8fd6c9ffe44291acd207a4d3cf7d6db5ac05f585ee1cf45db9fc6b153b08990f ] || bad 'the zxcvbn licence is not the pinned file'
    chown -R root:wheel \"\$r\" && chmod -R go-w,a+rX \"\$r\" && chmod 0400 \"\$r/EXPECTED\"
    echo \"\$r\"
  ") || { echo "install.sh: could not make the root-owned copy of the build; nothing was installed" >&2; exit 1; }
  case "$rdir" in /private/var/tmp/hushporter-install.*) ;; *) echo "install.sh: unexpected root copy path; refusing" >&2; exit 1 ;; esac
  [ "$(stat -f '%Su %Lp' "$rdir")" = "root 755" ] || { echo "install.sh: the build copy is not root-owned; refusing" >&2; exit 1; }
}
put() {
  which=$1
  # Inside the root shell: the recorded hashes, read as root from the 0400 file, must still match every file.
  rsudo sh -c "
    set -eu
    r='$rdir'
    [ \"\$(stat -f '%Su %Lp' \"\$r/EXPECTED\")\" = 'root 400' ] || { echo 'install.sh: hash record changed; aborting' >&2; exit 1; }
    (cd \"\$r\" && shasum -a 256 -c EXPECTED >/dev/null) || { echo 'install.sh: the build copy changed; aborting' >&2; exit 1; }
    install -d -o root -g wheel -m 755 '$dest'
    rm -rf '$mod' && cp -R \"\$r/mod\" '$mod' && chown -R root:wheel '$mod' && chmod -R go-w,a+rX '$mod'
    rm -rf '$dest/browser' && cp -R \"\$r/browser\" '$dest/browser' && chown -R root:wheel '$dest/browser' && chmod -R go-w,a+rX '$dest/browser'
    install -o root -g wheel -m 755 \"\$r/$which/hushporter\" '$dest/hushporter'
    install -o root -g wheel -m 755 \"\$r/gate/hushporter-gate\" '$dest/hushporter-gate'
    install -o root -g wheel -m 755 \"\$r/mcp/hushporter-mcp\" '$dest/hushporter-mcp'
    install -o root -g wheel -m 755 \"\$r/import/hushporter-import-helper\" '$dest/hushporter-import-helper'
    install -o root -g wheel -m 644 \"\$r/zxcvbn.js\" '$dest/zxcvbn.js'
    install -o root -g wheel -m 644 \"\$r/zxcvbn-LICENSE.txt\" '$dest/zxcvbn-LICENSE.txt'
    if [ -f \"\$r/SHA256SUMS\" ]; then install -o root -g wheel -m 644 \"\$r/SHA256SUMS\" '$dest/SHA256SUMS'; else rm -f '$dest/SHA256SUMS'; fi
    if [ '$which' = new ]; then rm -rf \"\$r\"; fi
  "
}

# --- rt03 end

# M20: SHA256SUMS next to the install, one line per installed file, sorted by path, so a copy of this install can be
# checked with `shasum -a 256 -c`. write_sums DIR OUT hashes every file under DIR (paths relative to DIR, byte order)
# and writes OUT. The image is built from the staged files, then checked against the installed ones at the end.
# --- write_sums begin (scripts/sumscheck tests this function by extracting it)
write_sums() {
  [ -d "$1" ] || { echo "write_sums: $1 is not a folder" >&2; return 1; }
  (cd "$1" && find . -type f ! -name SHA256SUMS ! -name SHA256SUMS.tmp | sed 's|^\./||' | LC_ALL=C sort | while IFS= read -r f; do
    shasum -a 256 "$f"
  done) > "$2.tmp" || { rm -f "$2.tmp"; return 1; }
  [ -s "$2.tmp" ] || { rm -f "$2.tmp"; echo "write_sums: nothing to hash in $1" >&2; return 1; }
  mv "$2.tmp" "$2"
}
# --- write_sums end

stagemod
sign hushporter "$stage/new/hushporter"
"$stage/new/hushporter" --version
# The broker starts only a gate signed by its own certificate under this identifier.
sign hushporter-gate "$stage/gate/hushporter-gate" "$here/egress/.build/release/hushporter-gate"
sign hushporter-mcp "$stage/mcp/hushporter-mcp" "$here/mcp/.build/release/hushporter-mcp"
# P21: the import parser, sandboxed to pure computation by its own first lines (built with native above).
sign hushporter-import-helper "$stage/import/hushporter-import-helper" "$here/native/.build/release/hushporter-import-helper"
cp "$here/native/Resources/zxcvbn.js" "$here/native/Resources/zxcvbn-LICENSE.txt" "$stage/"
fresh=1
upgrade=none
if [ -x "$dest/hushporter" ] && "$dest/hushporter" --version >/dev/null 2>&1; then
  fresh=0; upgrade=installed
elif [ -x "$legacy" ]; then
  fresh=0; upgrade=legacy
  # The bridge carries 0.2's own identifier, read from its signature: 0.2 hands over only to that.
  old_id=$(codesign -dv "$legacy" 2>&1 | sed -n 's/^Identifier=//p')
  sign "$old_id" "$stage/bridge/hushporter"
fi
# M20: the list of what is about to be installed, one line per installed file; the install step installs it with them.
# Never fatal: a failure only skips the list and says so.
# Chained with &&: set -e does not apply on the left of ||, so one failed copy must stop the list, never shorten it.
image="$stage/image"
{ mkdir -p "$image" \
  && cp "$stage/new/hushporter" "$image/hushporter" \
  && cp "$stage/gate/hushporter-gate" "$stage/mcp/hushporter-mcp" "$stage/import/hushporter-import-helper" "$image/" \
  && cp "$here/native/Resources/zxcvbn.js" "$here/native/Resources/zxcvbn-LICENSE.txt" "$image/" \
  && cp -R "$stage/mod" "$image/mod" \
  && cp -R "$stage/browser" "$image/browser" \
  && write_sums "$image" "$stage/SHA256SUMS"; \
} || { rm -f "$stage/SHA256SUMS"; echo "warning: could not write SHA256SUMS; installing without it"; }
rm -rf "$image"
# RT-03: from here on only the root-owned copy is used.
record
new="$rdir/new/hushporter"

# What the Touch ID panel must show, printed here before it asks: the panel's code hash is the build the vault goes to.
commit=$(git -C "$here" rev-parse --short HEAD 2>/dev/null || echo unknown)
git -C "$here" diff --quiet HEAD 2>/dev/null || commit="$commit plus uncommitted changes"
echo "new build: commit $commit, code hash cdhash:$(codesign -dvvv "$new" 2>&1 | sed -n 's/^CDHash=//p')"
echo "the vault move panel must show this code hash; cancel it if it shows another"
# M14: a first install (no earlier Hushporter, no askpass 0.2) opens the window once, so the Get Started card shows.
if [ "$upgrade" = installed ]; then
  cmp -s "$new" "$dest/hushporter" || "$dest/hushporter" handover "$new"
elif [ "$upgrade" = legacy ]; then
  echo "moving the askpass 0.2 vault into Hushporter (two sudo panels)"
  "$legacy" handover "$rdir/bridge/hushporter"
  put bridge
  "$dest/hushporter" handover "$new"
  # The 0.2 menu bar app holds nothing now; its login item gives way to Hushporter's below.
  for f in "$HOME"/Library/LaunchAgents/*.plist; do
    if /usr/libexec/PlistBuddy -c 'Print :ProgramArguments:0' "$f" 2>/dev/null | grep -qx "$legacy"; then
      launchctl bootout "gui/$(id -u)" "$f" 2>/dev/null || true
      rm -f "$f"
    fi
  done
fi
# The new build is installed from the root-owned copy; sudo asks through the installed build's panel when that build
# is trusted (an upgrade), else in this terminal.
put new
ls -l "$dest/hushporter" "$dest/hushporter-gate" "$dest/hushporter-mcp" "$dest/hushporter-import-helper" "$dest/zxcvbn.js" "$dest/zxcvbn-LICENSE.txt"
shasum -a 256 "$stage/new/hushporter" "$dest/hushporter"

# The menu bar app at login (a login item, not a schedule: it runs no checks on its own while the vault is locked).
cat > "$agent" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>hushporter.app</string>
  <key>ProgramArguments</key><array><string>$dest/hushporter</string><string>app</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>LimitLoadToSessionType</key><string>Aqua</string>
  <key>ProcessType</key><string>Interactive</string>
</dict></plist>
PLIST
launchctl bootout "gui/$(id -u)/hushporter.app" 2>/dev/null || true
# bootout returns before the old job is gone; bootstrap then fails with "Input/output error" (seen 2026-10-24).
for _ in 1 2 3 4 5; do launchctl bootstrap "gui/$(id -u)" "$agent" 2>/dev/null && break; sleep 1; done
launchctl print "gui/$(id -u)/hushporter.app" >/dev/null 2>&1 || echo "warning: the menu bar app did not start; run: launchctl bootstrap gui/$(id -u) $agent"
# Point Claude Code's hushporter marketplace at the installed mod, once, if it still reads the working tree.
if command -v claude >/dev/null 2>&1 && grep -qF "\"$here\"" "$HOME/.claude/plugins/known_marketplaces.json" 2>/dev/null; then
  echo "pointing the hushporter marketplace at $mod (it read the working tree)"
  claude plugin marketplace remove hushporter >/dev/null 2>&1 || true
  claude plugin marketplace add "$mod" >/dev/null 2>&1 && echo "marketplace: $mod" || echo "warning: could not re-add the marketplace; run: claude plugin marketplace add $mod"
fi
# Codex reads the same marketplace; point it at the installed mod too.
if [ -f "$HOME/.codex/config.toml" ] && grep -qxF "source = \"$here\"" "$HOME/.codex/config.toml"; then
  sed -i '' "s#^source = \"$here\"\$#source = \"$mod\"#" "$HOME/.codex/config.toml" && echo "codex marketplace: $mod"
fi
command -v claude >/dev/null 2>&1 && { claude plugin marketplace update hushporter >/dev/null 2>&1; claude plugin update hushporter@hushporter >/dev/null 2>&1; } || true
# A key whose hosts carry a port is refused from 0.4.59 on (the port used to be dropped): say which, never fail the
# install over it, so no key stops working without a word.
ported=$("$dest/hushporter" list --hosts 2>/dev/null | grep -F '(refused: ' | awk '{print $1}')
[ -n "$ported" ] && echo "warning: these keys name a host with a port, which is now refused (the gate sends only to 443); fix each with: hushporter rule NAME hosts HOST: $(echo $ported)"
# B5: a gate from before the gate lock (0.5.0-rc.2 and older) is invisible to the new one. `doctor` is read-only and
# notes it; say so here too, never fail the install over it.
"$dest/hushporter" doctor 2>/dev/null | grep '^note: no gate holds the gate lock' | sed 's/^note: /warning: /' || true
echo "installed: $dest/hushporter $("$dest/hushporter" --version), mod $mod"
# Only ask the app launchd started (its pid in app.pid), never start a second one: `app --window` against a running
# app posts a note and exits. A late app misses the note; then the card shows when the window is first opened.
if [ "$fresh" = 1 ]; then
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    lp=$(launchctl print "gui/$(id -u)/hushporter.app" 2>/dev/null | sed -n 's/^[[:space:]]*pid = //p' | head -1)
    if [ -n "$lp" ] && [ "$(cat "$HOME/.local/state/hushporter/app.pid" 2>/dev/null)" = "$lp" ]; then
      sleep 1; "$dest/hushporter" app --window >/dev/null 2>&1 || true; break
    fi
    sleep 1
  done
fi
if (cd "$dest" && shasum -a 256 -c SHA256SUMS >/dev/null 2>&1); then
  echo "SHA256SUMS: $dest/SHA256SUMS ($(wc -l < "$dest/SHA256SUMS" | tr -d ' ') files, each checked against the installed copy)"
else
  echo "warning: $dest/SHA256SUMS is missing or does not match the installed files"
fi
