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
put() {
  bin_path="$1"
  expected_bin_sha=$(shasum -a 256 "$bin_path" | cut -d' ' -f1)
  expected_sums_sha=""
  if [ -f "$stage/SHA256SUMS" ]; then
    expected_sums_sha=$(shasum -a 256 "$stage/SHA256SUMS" | cut -d' ' -f1)
  fi
  # RT-03: copy into a root-owned 0700 temp dir inside sudo and verify SHA256SUMS + binary digest
  # before touching $dest, closing the post-handover / pre-sudo staging TOCTOU window.
  SUDO_ASKPASS="$bin_path" DISPLAY="${DISPLAY:-:0}" sudo -A sh -c "
    set -eu
    rstage=\$(mktemp -d /var/root/hp-stage.XXXXXX 2>/dev/null || mktemp -d /tmp/hp-root-stage.XXXXXX)
    trap 'rm -rf \"\$rstage\"' EXIT
    chmod 700 \"\$rstage\"
    chown root:wheel \"\$rstage\"
    cp '$bin_path' \"\$rstage/hushporter\"
    got_bin=\$(shasum -a 256 \"\$rstage/hushporter\" | cut -d' ' -f1)
    [ \"\$got_bin\" = '$expected_bin_sha' ] || { echo 'install.sh: staged hushporter changed before sudo; aborting' >&2; exit 1; }
    cp '$stage/gate/hushporter-gate' \"\$rstage/hushporter-gate\"
    cp '$stage/mcp/hushporter-mcp' \"\$rstage/hushporter-mcp\"
    cp '$stage/import/hushporter-import-helper' \"\$rstage/hushporter-import-helper\"
    cp '$here/native/Resources/zxcvbn.js' \"\$rstage/zxcvbn.js\"
    cp '$here/native/Resources/zxcvbn-LICENSE.txt' \"\$rstage/zxcvbn-LICENSE.txt\"
    cp -R '$stage/mod' \"\$rstage/mod\"
    cp -R '$stage/browser' \"\$rstage/browser\"
    if [ -n '$expected_sums_sha' ]; then
      cp '$stage/SHA256SUMS' \"\$rstage/SHA256SUMS\"
      got_sums=\$(shasum -a 256 \"\$rstage/SHA256SUMS\" | cut -d' ' -f1)
      [ \"\$got_sums\" = '$expected_sums_sha' ] || { echo 'install.sh: SHA256SUMS changed before sudo; aborting' >&2; exit 1; }
      (cd \"\$rstage\" && shasum -a 256 -c SHA256SUMS >/dev/null) || { echo 'install.sh: staged file tampered before sudo; aborting' >&2; exit 1; }
    fi
    install -d -o root -g wheel -m 755 '$dest'
    rm -rf '$mod' && cp -R \"\$rstage/mod\" '$mod' && chown -R root:wheel '$mod' && chmod -R go-w,a+rX '$mod'
    rm -rf '$dest/browser' && cp -R \"\$rstage/browser\" '$dest/browser' && chown -R root:wheel '$dest/browser' && chmod -R go-w,a+rX '$dest/browser'
    install -o root -g wheel -m 755 \"\$rstage/hushporter\" '$dest/hushporter'
    install -o root -g wheel -m 755 \"\$rstage/hushporter-gate\" '$dest/hushporter-gate'
    install -o root -g wheel -m 755 \"\$rstage/hushporter-mcp\" '$dest/hushporter-mcp'
    install -o root -g wheel -m 755 \"\$rstage/hushporter-import-helper\" '$dest/hushporter-import-helper'
    install -o root -g wheel -m 644 \"\$rstage/zxcvbn.js\" '$dest/zxcvbn.js'
    install -o root -g wheel -m 644 \"\$rstage/zxcvbn-LICENSE.txt\" '$dest/zxcvbn-LICENSE.txt'
    [ ! -f \"\$rstage/SHA256SUMS\" ] || install -o root -g wheel -m 644 \"\$rstage/SHA256SUMS\" '$dest/SHA256SUMS'
  "
}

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

# What the Touch ID panel must show, printed here before it asks: the panel's code hash is the build the vault goes to.
commit=$(git -C "$here" rev-parse --short HEAD 2>/dev/null || echo unknown)
git -C "$here" diff --quiet HEAD 2>/dev/null || commit="$commit plus uncommitted changes"
echo "new build: commit $commit, code hash cdhash:$(codesign -dvvv "$stage/new/hushporter" 2>&1 | sed -n 's/^CDHash=//p')"
echo "the vault move panel must show this code hash; cancel it if it shows another"
# M14: a first install (no earlier Hushporter, no askpass 0.2) opens the window once, so the Get Started card shows.
fresh=1
if [ -x "$dest/hushporter" ] && "$dest/hushporter" --version >/dev/null 2>&1; then
  fresh=0
  cmp -s "$stage/new/hushporter" "$dest/hushporter" || "$dest/hushporter" handover "$stage/new/hushporter"
elif [ -x "$legacy" ]; then
  fresh=0
  echo "moving the askpass 0.2 vault into Hushporter (two sudo panels)"
  # The bridge carries 0.2's own identifier, read from its signature: 0.2 hands over only to that.
  old_id=$(codesign -dv "$legacy" 2>&1 | sed -n 's/^Identifier=//p')
  sign "$old_id" "$stage/bridge/hushporter"
  "$legacy" handover "$stage/bridge/hushporter"
  put "$stage/bridge/hushporter"
  "$dest/hushporter" handover "$stage/new/hushporter"
  # The 0.2 menu bar app holds nothing now; its login item gives way to Hushporter's below.
  for f in "$HOME"/Library/LaunchAgents/*.plist; do
    if /usr/libexec/PlistBuddy -c 'Print :ProgramArguments:0' "$f" 2>/dev/null | grep -qx "$legacy"; then
      launchctl bootout "gui/$(id -u)" "$f" 2>/dev/null || true
      rm -f "$f"
    fi
  done
fi
# M20: the list of what is about to be installed; the same sudo step installs it with the files.
# Never fatal: the vault is already handed over here, so a failure only skips the list and says so.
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
# The new build asks: it now owns the vault, so "Use Touch ID next time" saves the password where it can read it.
put "$stage/new/hushporter"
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
