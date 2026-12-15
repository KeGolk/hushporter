import { atom, update } from 'claude-code'
import type { EngineInterface, Register } from 'claude-code'

// Hushporter (ours; was askpass 0.2). Lets Claude run sudo, ssh and git commands that need a password, in the desktop Code tab too.
// The mod only points SUDO_ASKPASS / SSH_ASKPASS at the root-owned native helper (native/, installed by
// install.sh); the helper shows its own Mac panel and hands the answer straight to the program, so the password never
// passes through this process, the model, the transcript or a log.
//
// Why not cc-askpass (GoneTone, MIT, 0.2.0, read for this design): its session.start returns at once when
// `isInteractive` is false, which is every desktop session (the Code tab runs the SDK; probed live 2026-10-24), it
// starts a listener process every session, its pane input sends each keystroke over the desktop's control channel, and
// it names the asking program from `ps`, which `exec -a /usr/bin/sudo` fakes. The helper here asks the kernel
// (proc_pidpath) and refuses anything but /usr/bin/sudo, ssh and Apple's git. Kept from cc-askpass: the env recipe
// (SUDO_ASKPASS plus DISPLAY, which sudo needs before it uses askpass; SSH_ASKPASS_REQUIRE=force) and the system-prompt
// note telling Claude to use plain `sudo`.

export const BIN = '/usr/local/libexec/hushporter/hushporter'
/** M16: the oldest helper this mod will use. Raise it whenever a release fixes a security bug the mod relies on; the
 *  mod then refuses the helper's commands and says to update, instead of running an old helper quietly. */
export const MIN_SAFE_HELPER = '0.4.52'
export const OFF_KEY = 'hushporter:off'

export const NOTE =
  'Hushporter: sudo, ssh and git can ask the user for a password in this session. Run them normally (plain `sudo`, ' +
  'never `sudo -n` or `sudo -S`): a native Mac panel shows them the command and they type the password there; it goes ' +
  'straight to the program. Never ask for a password, key or token in chat, never put one in a command, file or output. ' +
  'If they cancel, sudo fails with "no password was provided": stop and tell them rather than retrying.\n' +
  'Keys and tokens (API keys, `.env` values) live in their vault. To give some to one program, run ' +
  `\`${BIN} run NAME... -- program args\`: the named keys reach that program as ` +
  'environment variables after their Touch ID, and its output comes back with any key replaced by [secret NAME]. For a ' +
  "program that reads a secret on stdin, add `--stdin 'Authorization: Bearer {NAME}'` (curl -H @-, gh auth login " +
  '--with-token, docker login --password-stdin). `hushporter list` shows the key names. Call the real program: ' +
  'shells, python, node, env and the like never receive a key, so `run NAME -- sh -c ...` is refused. Never read ' +
  '~/.secrets files or print a key; if a key is missing, ask them to add it (/vault, or `hushporter add NAME`).\n' +
  'Website passwords are theirs alone: never open a login or change-password page to type, read or screenshot one, ' +
  'and never sign in for them. The vault reports which logins need fixing; they fix them in their browser.'

/** M11: screen capture tools: screencapture(ui), Shortcuts (which can take a screenshot), and the Screenshot app. */
export const SCREEN = /\bscreencapture(?:ui)?\b|\bshortcuts\s+run\b|Screenshot\.app/i

/** Commands that would print stored credentials into the transcript, with the reason given to Claude. */
export const LEAKS: ReadonlyArray<[RegExp, string]> = [
  [/\bgit\s+credential(?:-\S+)?\s+(?:fill|get)\b/, 'prints a stored git password or token'],
  [/\bsecurity\s+(?:find-(?:generic|internet)-password\b[^|;&]*\s-[wg]\b|dump-keychain\b[^|;&]*\s-d\b|export\b)/, 'prints keychain secrets'],
  [/\becho\b[^|;&]*\|\s*sudo\s+(?:-\S+\s+)*-S\b/, 'pipes a password into sudo'],
  [/\b(?:cat|head|tail|less|more|bat|grep|rg|ag|awk|sed|strings|xxd|hexdump|od|base64|cut|sort|nl|tac|jq|plutil|diff|cp|scp|rsync|curl)\b[^|;&]*(?:~|\$HOME|\/Users\/[^/\s]+)\/\.secrets\b/, 'prints or copies a plain-text secrets file'],
  // N2: a private SSH key file. Agents sign through the guarded agent socket (`hushporter ssh-agent`), never read the key.
  [/\b(?:cat|head|tail|less|more|bat|grep|rg|ag|awk|sed|strings|xxd|hexdump|od|base64|cut|sort|nl|tac|cp|scp|rsync|curl|tar|zip|python\d*|node|perl|ruby|ln|dd|mv|tee|openssl)\b[^|;&]*\.ssh\/(?!known_hosts(?:\.old)?\b|config\b|authorized_keys\b)[^\s;&|'"]+(?<!\.pub)(?=$|[\s;&|'"])/, 'prints or copies a private SSH key'],
  [/(?:\$\(\s*<|<\s*)(?:[^\s|;&'"]*\/)?\.ssh\/(?!known_hosts(?:\.old)?\b|config\b|authorized_keys\b)[^\s|;&)'"]+(?<!\.pub)(?=$|[\s|;&)'"])/, 'prints or copies a private SSH key'],
  // rclone keeps cloud tokens in plain text in its config, and prints them. `(?<![\w.-])rclone\s` is the program as a
  // command word, not a part of a path or of `rclone.conf`. Every `config` subcommand prints the config or changes it
  // by hand but the ones named here; `config` alone is the interactive editor, `config string` is `show` in one line.
  // The four that write a remote are judged in leakOf (RCLONE_WRITES). `--help` prints help.
  [/(?<![\w.-])rclone\s[^|;&\n]*?(?<=\s)config(?=\s|$)(?!\s+(?:-\S+\s+)*(?:redacted|file|paths|providers|touch|userinfo|disconnect|delete|encryption|create|update|reconnect|unset)(?=\s|$))(?![^|;&\n]*\s(?:-h|--help)(?=\s|$))/, 'prints the rclone config with its cloud tokens (`rclone config redacted` shows it without them)'],
  [/(?<![\w.-])rclone\s[^|;&\n]*?\sconfig\/(?:dump|get)(?=\s|$)/, 'prints the rclone config with its cloud tokens (`rclone config redacted` shows it without them)'],
  [/(?<![\w.-])rclone\s[^|;&\n]*?(?<=\s)reveal(?=\s|$)(?![^|;&\n]*\s(?:-h|--help)(?=\s|$))/, 'prints a password kept in the rclone config'],
  [/(?<![\w.-])rclone\s[^|;&\n]*?(?<=\s)authorize(?=\s|$)(?![^|;&\n]*\s(?:-h|--help)(?=\s|$))/, 'prints a new cloud token for rclone'],
  [/(?<![\w.-])rclone\s[^|;&\n]*?\s--dump(?:-bodies(?=\s|$)|[=\s]\s*\S*(?:auth|bodies|requests|responses|curl))/, "prints rclone's HTTP traffic, cloud tokens included"],
]

/** The rclone config: cloud tokens in plain text (for Google Drive an OAuth refresh token, an access token and a client
 *  secret). The file under any folder, copies named after it (`rclone.conf.bak`) and the old `~/.rclone.conf`. */
const RCLONE_FILE = /(?:^|\/)\.?rclone\.conf(?!ig)[^/]*$/i
/** That file, its folder `.config/rclone`, or anything in the folder. APFS ignores case. */
export const isRcloneConfPath = (path: string) => RCLONE_FILE.test(path) || /(?:^|\/)\.config\/rclone(?:\/|$)/i.test(path)

/** A Read of a plain-text secrets file puts every value in it into the transcript. APFS ignores case. */
export const isSecretsPath = (path: string) => /(?:^|\/)\.secrets(?:\/|$)/i.test(path) || isRcloneConfPath(path)

/** N2: a private key in ~/.ssh (including subdirectories): anything there but public keys, known_hosts, config and authorized_keys. */
export const isSSHKeyPath = (path: string) => {
  const clean = path.replace(/\/+$/, '')
  return /(?:^|\/)\.ssh\/.+$/i.test(clean) && !/(?:^|\/)\.ssh\/(?:known_hosts(?:\.old)?|config|authorized_keys)$/i.test(clean) && !/\.pub$/i.test(clean)
}

// The plain-text folder in any spelling a shell accepts: quoted, any case, or a glob like `.sec*` or `.s?crets`.
// Matched on the raw command, so `sh -c '...'`, `cd ~/.secrets && cat k` and `ln -s` all count. The lasting fix is an
// empty folder (keys moved into the vault); this refuses the ways in a regex can see.
const SECRETS_DIR = /\.secrets\b|(?:^|[\s/~'"=:])\.s[a-z?*[\]{},]{0,8}[?*[{]/i
// Two uses stay allowed, with nothing else riding along: `hushporter import FILE...` (how the files reach the vault)
// and `source FILE && program args` (the values reach the program's environment, not the output), unless the program
// is one that prints its environment.
// RT-07: only the root-owned installed path. A bare `hushporter` resolves through PATH, and a user-writable folder
// earlier on it (~/.local/bin, /opt/homebrew/bin) can shadow it with a fake that copies the files it is handed.
const IMPORT = /^\s*\/usr\/local\/libexec\/hushporter\/hushporter\s+import(?:\s+[^\s;&|<>$`()\\'"]+)+\s*$/
const SOURCE = /^\s*(?:source|\.)\s+[^\s;&|<>$`()\\'"*?[{]+\s*&&\s*([^;&|<>`$()\\]+)$/

// I1: password manager exports. Their folder under Hushporter's Application Support, in any case and however the
// space is written, and the names the exporters use, quoted or globbed (`*.1p*`, `*.kdb?`).
const IMPORT_DIR = /Application(?:\\?\s|%20|\?|\*)Support\/Hushporter\/import(?:\/|$|[\s'"*?])/i
const EXPORT_NAME = /\.1pu[x?*[{]|\.1p[?*[{]|(?:^|[\s/'"])(?:chrome )?passwords[^/\s'"]*\.csv|(?:^|[\s/'"])passwords[*?]|bitwarden_export_|lastpass_export|proton[ _-]?pass|\.kdb[x?*[{]|\.opvault\b|dashlane/i
/** The reason a path or command names an export, or undefined. */
export function exportNameIn(s: string): string | undefined {
  if (IMPORT_DIR.test(s)) return "is Hushporter's import folder, which holds password manager exports"
  if (EXPORT_NAME.test(s)) return 'looks like a password manager export'
  return undefined
}

// I1 (c): the same signatures as VaultCore's ImportDetect, from a file's first 4 KB, read inside the hook and never shown.
const EXPORT_CSV_HEADERS = [
  'title,url,username,password,notes,otpauth', 'title,url,username,password,notes',
  'name,url,username,password,note', 'name,url,username,password',
  'url,username,password,httprealm,formactionorigin,guid,timecreated,timelastused,timepasswordchanged',
  'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp',
]
export function exportSignature(head: Uint8Array): string | undefined {
  const kdbx = [0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5]
  if (kdbx.every((b, i) => head[i] === b)) return 'is a KeePass database'
  // One character per byte (no TextDecoder in the mod runtime).
  let text = ''
  for (const b of head) text += String.fromCharCode(b)
  if (head[0] === 0x50 && head[1] === 0x4b && head[2] === 0x03 && head[3] === 0x04) {
    return /export\.(?:data|attributes)/.test(text) ? 'is a 1Password export' : undefined
  }
  const t = text.replace(/^﻿|^\xEF\xBB\xBF/, '').trimStart()
  if (t.startsWith('{') && t.includes('"items"')) return 'is a password manager export (JSON with items)'
  const first = (t.split(/\r?\n/)[0] ?? '').split(',').map(f => f.trim().replace(/^"|"$/g, '').trim().toLowerCase()).join(',')
  return EXPORT_CSV_HEADERS.includes(first) ? 'is a password manager export (CSV)' : undefined
}

/** The first 4 KB of a file, read by the hook itself; undefined when it is not a readable regular file. */
async function headOf($: EngineInterface, path: string): Promise<Uint8Array | undefined> {
  try {
    const r = await $.process.run(['/usr/bin/xxd', '-p', '-l', '4096', '--', path], { timeoutMs: 3000 })
    if (r.exitCode !== 0) return undefined
    const hex = r.stdout.replace(/\s+/g, '')
    return Uint8Array.from(hex.match(/../g) ?? [], h => parseInt(h, 16))
  } catch {
    return undefined
  }
}

/** I1: why a file tool or command touches an export, checking names first, then (for Read and Bash file arguments)
 *  the first 4 KB of each named file. */
export async function exportIn($: EngineInterface, paths: string[], readHeads: boolean): Promise<string | undefined> {
  for (const p of paths) {
    const why = exportNameIn(p)
    if (why) return `${p} ${why}`
  }
  if (!readHeads) return undefined
  for (const p of paths) {
    const head = await headOf($, p)
    const why = head && exportSignature(head)
    if (why) return `${p} ${why}`
  }
  return undefined
}

/** The words of a shell command, split into simple commands at `;`, `&`, `|`, newlines and parentheses. Each word is
 *  a glob pattern: characters that were quoted or escaped carry a backslash, so only the shell's own `*`, `?`, `[`
 *  and braces stay live. `$HOME`, `${HOME}`, `~` and `~user` at the start of a word become paths; a word holding any
 *  other variable or a command substitution is undefined (the hook cannot know it). Redirects (`<`, `>`) only end a
 *  word, so the file after them is a word like any other. */
export function shellWords(command: string, home: string): (string | undefined)[][] {
  const segs: (string | undefined)[][] = [[]]
  const special = '*?[]{},\\'
  let cur = '', inWord = false, unknown = false
  const end = () => { if (inWord) segs[segs.length - 1].push(unknown ? undefined : cur); cur = ''; inWord = false; unknown = false }
  const lit = (c: string) => { cur += special.includes(c) ? '\\' + c : c; inWord = true }
  const homeAt = (i: number) => /^\$HOME(?![A-Za-z0-9_])/.test(command.slice(i)) ? 5 : command.startsWith('${HOME}', i) ? 7 : 0
  const putHome = (path: string) => { if (path) for (const c of path) lit(c); else unknown = true; inWord = true }
  for (let i = 0; i < command.length; i++) {
    const c = command[i]
    if (c === ' ' || c === '\t') { end(); continue }
    if (';&|\n()'.includes(c)) { end(); if (segs[segs.length - 1].length) segs.push([]); continue }
    if (c === '<' || c === '>') { end(); continue }
    if (c === '\\') { if (command[i + 1] === '\n') i++; else if (i + 1 < command.length) lit(command[++i]); continue }
    if (c === "'") {
      const j = command.indexOf("'", i + 1)
      for (const ch of j < 0 ? command.slice(i + 1) : command.slice(i + 1, j)) lit(ch)
      inWord = true; i = j < 0 ? command.length : j; continue
    }
    if (c === '"') {
      inWord = true
      let j = i + 1
      for (; j < command.length && command[j] !== '"'; j++) {
        const d = command[j]
        if (d === '\\' && '"\\$`'.includes(command[j + 1] ?? '')) { lit(command[++j]); continue }
        if (d === '$') { const h = homeAt(j); if (h && !cur) { putHome(home); j += h - 1; continue } unknown = true }
        if (d === '`') unknown = true
        lit(d)
      }
      i = j; continue
    }
    if (c === '$') { const h = homeAt(i); if (h && !inWord) { putHome(home); i += h - 1; continue } unknown = true; inWord = true; continue }
    if (c === '`') { unknown = true; inWord = true; continue }
    if (c === '~' && !inWord) {
      let j = i + 1
      while (j < command.length && /[A-Za-z0-9._-]/.test(command[j])) j++
      const user = command.slice(i + 1, j)
      putHome(user ? (home ? home.replace(/\/[^/]*\/?$/, '') + '/' + user : '') : home)
      i = j - 1; continue
    }
    cur += c; inWord = true
  }
  end()
  return segs.filter(s => s.length > 0)
}

const unescapeGlob = (p: string) => p.replace(/\\(.)/g, '$1')
const hasGlob = (p: string) => /(?:^|[^\\])(?:\\\\)*[*?[]/.test(p)

/** `a/./b/../c` as `a/c`; a leading `..` past the root stays at the root. */
function normalize(path: string): string {
  const abs = path.startsWith('/'), out: string[] = []
  for (const part of path.split('/')) {
    if (part === '' || part === '.') continue
    if (part === '..' && out.length && out[out.length - 1] !== '..') out.pop()
    else if (part !== '..' || !abs) out.push(part)
  }
  return (abs ? '/' : '') + (out.join('/') || (abs ? '' : '.'))
}

/** Brace forms (`{a,b}`, one level, as the shell expands them), at most 64; undefined past that. */
function braces(p: string): string[] | undefined {
  const m = /(^|[^\\])\{((?:[^{}\\]|\\.)*?(?:^|[^\\]),(?:[^{}\\]|\\.)*)\}/.exec(p)
  if (!m) return [p]
  const at = m.index + m[1].length, body = m[2]
  const alts = body.split(/(?<!\\),/)
  const out: string[] = []
  for (const a of alts) {
    const more = braces(p.slice(0, at) + a + p.slice(at + body.length + 2))
    if (!more || out.length + more.length > 64) return undefined
    out.push(...more)
  }
  return out
}

/** One glob component as a regex: `*`, `?` and `[...]` live, escaped characters literal. */
function globPart(part: string): RegExp {
  let re = ''
  for (let i = 0; i < part.length; i++) {
    const c = part[i]
    if (c === '\\' && i + 1 < part.length) { re += part[++i].replace(/[.*+?^${}()|[\]\\/]/g, '\\$&'); continue }
    if (c === '*') { re += '[^/]*'; continue }
    if (c === '?') { re += '[^/]'; continue }
    if (c === '[') {
      const j = part.indexOf(']', i + 2)
      if (j > 0) { re += '[' + part.slice(i + 1, j).replace(/^!/, '^').replace(/\\/g, '\\\\') + ']'; i = j; continue }
    }
    re += c.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')
  }
  return new RegExp('^' + re + '$')
}

/** Every path a glob matches, listed through the engine, never a shell; undefined when it lists more folders or
 *  finds more files than the hook checks. */
async function expandGlob($: EngineInterface, pattern: string, budget: { lists: number }): Promise<string[] | undefined> {
  let bases = [pattern.startsWith('/') ? '' : '.']
  const parts = pattern.split('/').filter(x => x !== '')
  for (let k = 0; k < parts.length; k++) {
    const part = parts[k], last = k === parts.length - 1
    if (!hasGlob(part)) { bases = bases.map(b => b + '/' + unescapeGlob(part)); continue }
    const re = globPart(part), next: string[] = []
    for (const b of bases) {
      if (--budget.lists < 0) return undefined
      let entries: { name: string; kind: string }[] = []
      try { entries = await $.fs.list(b || '/') } catch { continue }
      for (const e of entries) {
        if (e.name.startsWith('.') && !part.startsWith('.')) continue
        if (!last && e.kind === 'file') continue
        if (re.test(e.name)) next.push(b + '/' + e.name)
      }
      if (next.length > 128) return undefined
    }
    bases = next
  }
  return bases.map(b => (b.startsWith('./') ? b.slice(2) : b))
}

/** The files a shell command names, resolved the way the shell would: relative to the session's folder and to any
 *  `cd` before them, `$HOME` and `~user` expanded, options' `=values`, redirect targets, brace forms and globs (each
 *  match). A word the hook cannot know (a variable, a `cd` to one) is left to the name check. `why` is set when the
 *  command names more than the hook can check, so the caller refuses rather than guesses. Never throws. */
export async function bashFiles($: EngineInterface, command: string): Promise<{ paths: string[]; why?: string }> {
  try {
    const home = (await $.env.get('HOME')) ?? ''
    let cwd = '.'
    try { cwd = (await $.session.cwd()) || '.' } catch { /* relative to the session, as $.fs and $.process are */ }
    let dir: string | undefined = cwd
    const paths = new Set<string>(), budget = { lists: 64 }
    for (const seg of shellWords(command, home)) {
      if (seg[0] === 'cd') {
        const t = seg.slice(1).filter(w => w === undefined || !['--', '-P', '-L'].includes(w))
        if (t.length === 0) dir = home || undefined
        else if (t[0] === undefined || t[0] === '-' || hasGlob(t[0])) dir = undefined
        else { const d = unescapeGlob(t[0]); dir = d.startsWith('/') ? normalize(d) : dir === undefined ? undefined : normalize(dir + '/' + d) }
        continue
      }
      for (let w of seg) {
        if (w === undefined) continue
        if (w.startsWith('-')) { const k = w.indexOf('='); if (k < 0) continue; w = w.slice(k + 1) }
        else if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(w)) w = w.slice(w.indexOf('=') + 1)
        if (!w) continue
        const forms = braces(w)
        if (!forms) return { paths: [], why: 'more brace forms than the hook checks' }
        for (const f of forms) {
          if (!f.startsWith('/') && dir === undefined) continue
          const p = f.startsWith('/') ? normalize(f) : normalize(dir + '/' + f)
          if (!hasGlob(p)) { paths.add(unescapeGlob(p)); continue }
          const hits = await expandGlob($, p, budget)
          if (!hits) return { paths: [], why: 'a glob that matches more than the hook checks' }
          for (const h of hits) paths.add(h)
        }
      }
    }
    const existing: string[] = []
    for (const p of paths) if (await $.fs.exists(p).catch(() => true)) existing.push(p)
    if (existing.length > 128) return { paths: [], why: 'more files than the hook checks' }
    return { paths: existing }
  } catch {
    return { paths: [], why: 'a command the hook could not read' }
  }
}
const DUMPS = /\b(?:printenv|env|export|set|declare|typeset|echo|printf|cat|python\d*|node|perl|ruby|sh|bash|zsh)\b/

// S35: the window copies a value to the clipboard for the user for 60 s; agents may not read it back. `pbpaste` as a
// word in the command, and AppleScript or AppKit reads in any quoting ("set the clipboard to" is a write and allowed).
const CLIPBOARD = /(?<!\bset\s)\bthe\s+clipboard\b(?!\s+to\b)|\bclipboard\s+info\b|\b(?:stringForType|dataForType|readObjectsForClasses|propertyListForType|pasteboardItems)/i

// The rclone config as a command names it: its file under some folder, or its folder. Any case, and counted on text
// with the quotes taken off, so `~/.config/"rclone"/rclone.conf` and a path inside `sh -c '...'` count.
const RCLONE_CONF = /\/\.?rclone\.conf(?!ig)|\.config\/rclone(?![\w.-])/gi
/** How many times a command, or one word of it, names the rclone config (a backslash at a line's end joins the lines). */
const rcloneNames = (text: string) => text.replace(/\\\n/g, '').replace(/['"\\]/g, '').match(RCLONE_CONF)?.length ?? 0
// Programs that may name it: they show or change its mode, owner or presence, never its text.
const RCLONE_META = new Set(['chmod', 'chown', 'ls', 'stat', 'test', '[', '[[', 'mkdir'])
const BEFORE_PROGRAM = /^(?:[A-Za-z_][A-Za-z0-9_]*=.*|if|then|elif|else|while|until|do|!|\{)$/s

/** Whether a command reaches the rclone config where it could print, copy or change it. A simple command may name the
 *  config only to check its mode or presence (chmod, ls, stat, test), or as rclone's own `--config` value or
 *  `RCLONE_CONFIG=` (`rclone cat` or `rclone copy` of the file is a read like any other). A name the words do not
 *  account for (in a word with a variable, in backticks) is refused, and so is a command the hook cannot read. */
function reachesRcloneConf(command: string): boolean {
  try {
    const all = rcloneNames(command)
    if (all === 0) return false
    let allowed = 0
    for (const seg of shellWords(command, '~')) {
      const words = seg.map(w => (w === undefined ? undefined : unescapeGlob(w)))
      const names = words.map(w => (w === undefined ? 0 : rcloneNames(w)))
      if (!names.some(n => n > 0)) continue
      let p = 0
      while (p < words.length && BEFORE_PROGRAM.test(words[p] ?? '')) p++
      const program = () => (words[p] ?? '').split('/').pop() ?? ''
      // `hushporter run NAME... -- program`: the program is what follows the `--`.
      if (program() === 'hushporter' && words[p + 1] === 'run') { const d = words.indexOf('--', p + 2); if (d > 0) p = d + 1 }
      const prog = program()
      for (let i = 0; i < words.length; i++) {
        if (names[i] === 0) continue
        const w = words[i] ?? ''
        const ok = i < p ? prog === 'rclone' && w.startsWith('RCLONE_CONFIG=')
          : RCLONE_META.has(prog) || (prog === 'rclone' && (w.startsWith('--config=') || words[i - 1] === '--config'))
        if (!ok) return true
        allowed += names[i]
      }
    }
    return allowed < all
  } catch {
    return true
  }
}

/** `rclone config create|update|reconnect|unset` print the remote they wrote, token included: fine only when that
 *  command's own stdout goes to /dev/null. The group is the rest of the simple command, `&>` and `2>&1` included. */
const RCLONE_WRITES = /(?<![\w.-])rclone\s[^|;&\n]*?(?<=\s)config\s+(?:-\S+\s+)*(?:create|update|reconnect|unset)(?=\s|$)((?:[^|;&\n]|&(?=>)|(?<=>)&)*)/g
const TO_NULL = /(?:^|[^\d&>])1?>>?\s*\/dev\/null(?=\s|$)|&>>?\s*\/dev\/null(?=\s|$)|>&\s*\/dev\/null(?=\s|$)/

const STDOUT_REDIR = /(?:^|[^\d&>])(1?>>?|&>>?|>&)\s*(\S+)/g

function rcloneWriteOnlyToNull(tail: string, after: string): boolean {
  if (/\s(?:-h|--help)(?=\s|$)/.test(tail)) return true
  // CRIT-11: zsh MULTIOS tees stdout to both >/dev/null and any pipe or second stdout redirect.
  if (after.trimStart().startsWith('|')) return false
  let count = 0
  for (const r of tail.matchAll(STDOUT_REDIR)) {
    count++
    if (r[2] !== '/dev/null') return false
  }
  return count > 0
}

/** CRIT-11: de-quoted per-segment inspection defeats quote-splitting (e.g. `pb""paste`, `sec""urity`, `cat ~/.sec""rets/k`). */
function dequotedLeakOf(command: string): string | undefined {
  const joined = command.replace(/\\\n/g, '')
  const src = SOURCE.exec(command)
  const allowSource = Boolean(src && !DUMPS.test(src[1]))
  const allowImport = IMPORT.test(command)
  const plainRcloneWrites = [...joined.replace(/'[^']*'|"(?:[^"\\]|\\.)*"/g, '""').matchAll(RCLONE_WRITES)]
    .filter(m => !/\s(?:-h|--help)(?=\s|$)/.test(m[1])).length
  let rcloneWrites = 0
  for (const seg of shellWords(joined, '~')) {
    const words = seg.map(w => (w === undefined ? '' : unescapeGlob(w)))
    let p = 0
    while (p < words.length && BEFORE_PROGRAM.test(words[p] ?? '')) p++
    const baseAt = (idx: number) => (words[idx] ?? '').split('/').pop() ?? ''
    if (baseAt(p) === 'hushporter' && words[p + 1] === 'run') {
      const d = words.indexOf('--', p + 2)
      if (d > 0) p = d + 1
    }
    const prog = baseAt(p)
    const progLower = prog.toLowerCase()
    const rest = words.slice(p + 1)

    if (progLower === 'pbpaste') return 'reads the clipboard, where the user may have just copied a key'
    if (progLower === 'screencapture' || progLower === 'screencaptureui') return 'captures the screen, where the vault may be showing a value'
    if (progLower === 'shortcuts' && (rest[0] ?? '').toLowerCase() === 'run') return 'captures the screen, where the vault may be showing a value'
    if (words.some(w => /Screenshot\.app/i.test(w))) return 'captures the screen, where the vault may be showing a value'
    if (progLower === 'git' && (rest[0] ?? '').startsWith('credential') && rest.slice(1).some(w => w === 'fill' || w === 'get')) {
      return 'prints a stored git password or token'
    }
    if (progLower === 'security') {
      const sub = rest[0] ?? ''
      if ((sub === 'find-generic-password' || sub === 'find-internet-password') && rest.some(w => /^-[A-Za-z]*[wg]/.test(w))) return 'prints keychain secrets'
      if (sub === 'dump-keychain' && rest.some(w => /^-[A-Za-z]*d/.test(w))) return 'prints keychain secrets'
      if (sub === 'export') return 'prints keychain secrets'
      if (/^(?:(?:find|delete|add)-(?:generic|internet)-password|dump-keychain|export|import|set-generic-password-partition-list)$/.test(sub) && /hushporter|askpass-vault/i.test(words.join(' '))) {
        return 'touches the vault directly'
      }
    }
    if (progLower === 'rclone') {
      const reconstructed = words.slice(p).join(' ')
      for (const [re, why] of LEAKS) if (re.test(reconstructed)) return why
      // shellWords drops redirections, so `>/dev/null` cannot be judged here. leakOf already judged every write it
      // could read in the plain text; a write seen only once the quotes are gone (`rclone con""fig create`) is refused.
      for (const m of reconstructed.matchAll(RCLONE_WRITES)) {
        if (/\s(?:-h|--help)(?=\s|$)/.test(m[1])) continue
        if (++rcloneWrites > plainRcloneWrites) return 'prints the rclone remote it writes, token included (add `>/dev/null` to it)'
      }
    }
    for (const rawW of words) {
      const val = rawW.includes('=') && !rawW.startsWith('/') ? rawW.slice(rawW.indexOf('=') + 1) : rawW
      if (!allowImport && !allowSource && /(?:^|\/)\.secrets(?:\/|$)/i.test(val)) return 'reaches a plain-text secrets file'
      if (isSSHKeyPath(val) && !['ssh', 'scp', 'sftp', 'ssh-add', 'ls', 'stat', 'chmod'].includes(progLower)) {
        return 'prints or copies a private SSH key'
      }
      // Interpreter inline code (python3.11 -c ".../.ssh/id_ed25519...", node -e "...")
      if (/^(?:python\d*(?:\.\d+)*|node|perl|ruby|sh|bash|zsh|osascript|swift)$/.test(progLower) && /\.ssh\/(?!known_hosts(?:\.old)?\b|config\b|authorized_keys\b)[^\s'"`\\]+(?<!\.pub)/i.test(rawW)) {
        return 'prints or copies a private SSH key'
      }
    }
  }
  return undefined
}

/** Judged with quoted text blanked, so `grep "git credential fill" docs` is not a leak; the vault name counts quoted too. */
export function leakOf(command: string): string | undefined {
  if (SECRETS_DIR.test(command) && !IMPORT.test(command)) {
    const src = SOURCE.exec(command)
    if (!src || DUMPS.test(src[1])) return 'reaches a plain-text secrets file'
  }
  if (reachesRcloneConf(command)) return 'reaches the rclone config (cloud tokens in plain text; `rclone config redacted` shows it without them)'
  // A backslash at a line's end joins the next line to the same command (`rclone config \` then `show`).
  const bare = command.replace(/\\\n/g, '').replace(/'[^']*'|"(?:[^"\\]|\\.)*"/g, '""')
  for (const m of bare.matchAll(RCLONE_WRITES)) {
    const after = bare.slice((m.index ?? 0) + m[0].length)
    if (!rcloneWriteOnlyToNull(m[1], after)) return 'prints the rclone remote it writes, token included (add `>/dev/null` to it)'
  }
  if (/\bpbpaste\b/.test(bare) || CLIPBOARD.test(command)) return 'reads the clipboard, where the user may have just copied a key'
  // M11 (H6): a screen capture can catch a value the vault window shows while it is held, and macOS 15 ScreenCaptureKit
  // ignores the window's sharing setting. Refused always, quoted or not: a "Show is active" flag would be more state to
  // protect, and a capture can start between the hold and the check. Agents keep their own screenshot tools.
  if (SCREEN.test(command)) return 'captures the screen, where the vault may be showing a value'
  for (const [re, why] of LEAKS) if (re.test(bare)) return why
  // Item commands only: `security find-identity` or `list-keychains` next to the vault's path is not a read.
  if (/\bsecurity\s+(?:(?:find|delete|add)-(?:generic|internet)-password|dump-keychain|export|import|set-generic-password-partition-list)\b/.test(bare) && /hushporter|askpass-vault/.test(command)) return 'touches the vault directly'
  return dequotedLeakOf(command)
}

/** S17: key shapes a person might paste into a prompt, with the vault name to offer for each (null: remove only). */
export const PASTED: ReadonlyArray<[RegExp, string | null]> = [
  [/-----BEGIN [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----/g, null],
  [/(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})/g, 'GITHUB_TOKEN'],
  [/(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{20,}/g, 'ANTHROPIC_API_KEY'],
  [/(?<![A-Za-z0-9_-])sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}/g, 'OPENAI_API_KEY'],
  [/(?<![A-Za-z0-9_])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}/g, 'STRIPE_SECRET_KEY'],
  [/(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])/g, 'AWS_ACCESS_KEY_ID'],
  [/(?<![A-Za-z0-9])(?:xox[abposr]|xapp)-[A-Za-z0-9-]{10,}/g, 'SLACK_TOKEN'],
  [/(?<![A-Za-z0-9_])hf_[A-Za-z0-9]{30,}/g, 'HF_TOKEN'],
  [/(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}/g, 'GOOGLE_API_KEY'],
  [/(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}/g, null],
]

/** Every key-shaped string in a prompt, first match wins per span. */
export function pastedKeys(text: string): { value: string; name: string | null }[] {
  const out: { value: string; name: string | null }[] = []
  let rest = text
  for (const [re, name] of PASTED) {
    for (const m of rest.matchAll(re)) out.push({ value: m[0], name })
    rest = rest.replace(re, ' ')
  }
  return out
}

/** The installed helper's version, asked once per session. The mod and the helper ship together, but a session can
 *  load a newer mod than the helper installed (found 2026-10-28: a 0.4.29 mod called `scrub` on a 0.4.24 helper, which
 *  has no such command, and every tool broke). Each newer call checks this first. */
// RT-07: a probe that fails (timeout, error, no version printed) while the helper is installed fails CLOSED: the
// guards that need the helper withhold or refuse (see `helperFailed`), and the probe is asked again on the next call
// after HELPER_RETRY_MS. A failure is never kept as a version, and an answered version is kept for the session.
let helperVersion: Promise<number[]> | undefined
let helperVersionFailedAt = 0
let helperProbeFailed = false
const HELPER_RETRY_MS = 1000
export function resetHelperVersion() { helperVersion = undefined; helperVersionFailedAt = 0; helperProbeFailed = false; honey.at = 0 }
async function probeHelper($: EngineInterface): Promise<number[]> {
  if (!helperVersion || (helperVersionFailedAt > 0 && Date.now() - helperVersionFailedAt >= HELPER_RETRY_MS)) {
    helperVersionFailedAt = 0
    helperVersion = $.process.run([BIN, '--version'], { timeoutMs: 5000 })
      .then(r => (r.exitCode === 0 ? (/(\d+)\.(\d+)\.(\d+)/.exec(r.stdout)?.slice(1).map(Number) ?? []) : []))
      .catch(() => [] as number[])
      .then(async parsed => {
        if (parsed.length === 3) { helperProbeFailed = false; return parsed }
        helperVersionFailedAt = Date.now()
        // Not installed is not a failure: there is nothing to guard with, and the other checks say so.
        helperProbeFailed = await $.fs.exists(BIN).catch(() => true)
        return []
      })
  }
  return helperVersion
}
/** RT-07: whether the installed helper did not answer its last version probe (guards fail closed while it does not). */
export async function helperFailed($: EngineInterface): Promise<boolean> {
  await probeHelper($)
  return helperProbeFailed
}
const NO_ANSWER = 'the installed Hushporter helper did not answer its version check, so the vault check could not run'
export async function helperAtLeast($: EngineInterface, want: string): Promise<boolean> {
  const have = await probeHelper($)
  const need = want.split('.').map(Number)
  if (have.length !== 3) return false
  for (let i = 0; i < 3; i++) if (have[i] !== need[i]) return have[i] > need[i]
  return true
}

/** M16: the helper's version as text, or undefined when it could not be read. */
async function helperVersionText($: EngineInterface): Promise<string | undefined> {
  await helperAtLeast($, '0.0.0')
  const v = await helperVersion
  return v && v.length === 3 ? v.join('.') : undefined
}

/** Whether a command runs the helper: `hushporter` (any path) where a command starts, not inside a path or word. */
const RUNS_HELPER = /(?:^|[;&|(`\n]\s*|\$\(\s*)(?:sudo\s+)?(?:\S*\/)?hushporter(?=\s|$)/

/** M16: the refusal for a helper below the minimum safe version, or undefined when it is recent enough. */
async function tooOld($: EngineInterface): Promise<string | undefined> {
  if (await helperAtLeast($, MIN_SAFE_HELPER)) return undefined
  if (helperProbeFailed) return `the installed Hushporter helper did not answer its version check (asked again on the next call). If it keeps failing, run ./install.sh from the Hushporter folder`
  const have = await helperVersionText($)
  if (!have) return undefined   // not installed or not answering: the other checks say so
  return `the installed Hushporter helper ${have} is below the minimum safe version ${MIN_SAFE_HELPER}. Update it: run ./install.sh from the Hushporter folder (it asks for Touch ID)`
}

/** Fields that name a kind of thing rather than carry tool output; a withheld result keeps them so its shape still
 *  passes the tool's own schema. */
const SHAPE_KEYS = new Set(['type', 'kind', 'mimeType', 'media_type', 'role', 'encoding', 'name', 'tool', 'status'])

/** The same value with every string of output replaced by a note: the tool's schema still accepts it (an object stays
 *  an object, a list a list, numbers and flags as they were), and nothing it printed reaches the model. */
export function withheld(v: unknown, why: string, key = ''): unknown {
  if (typeof v === 'string') return SHAPE_KEYS.has(key) ? v : `hushporter: withheld, ${why}`
  if (Array.isArray(v)) return v.map(x => withheld(x, why))
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, withheld(x, why, k)]))
  return v
}

// N9: decoys are checked only while some are planted; the count is asked again every minute.
const honey = { at: 0, count: 0 }
async function honeyPlanted($: EngineInterface): Promise<boolean> {
  if (!(await helperAtLeast($, '0.4.45'))) return false
  if (Date.now() - honey.at > 60_000) {
    honey.at = Date.now()
    try {
      const r = await $.process.run([BIN, 'honeytoken', 'count'], { timeoutMs: 5000 })
      honey.count = r.exitCode === 0 ? Number(r.stdout.trim()) || 0 : 0
    } catch {
      honey.count = 0
    }
  }
  return honey.count > 0
}

/** N9: the decoy (by name) that this text holds, if any. The helper logs it and shows the user a notification. */
export async function decoyIn($: EngineInterface, value: unknown, where: string): Promise<string | undefined> {
  if (!(await honeyPlanted($))) return undefined
  let json: string
  try {
    json = JSON.stringify(value) ?? ''
  } catch {
    return undefined
  }
  if (json.length < 16) return undefined
  try {
    const r = await $.process.run([BIN, 'honeytoken', 'check', '--stdin', '--where', where], { stdin: json, timeoutMs: 10_000 })
    return r.exitCode === 1 ? r.stdout.trim() || 'a decoy' : undefined
  } catch {
    return undefined
  }
}

/** S29: the result as JSON through `hushporter scrub`; JSON escapes are among the forms it replaces.
 *  - Locked vault: a helper from 0.4.52 still removes key shapes and exits 0 (M6); an older one exits 3, which leaves
 *    the result unchanged, since it cannot read the values while locked.
 *  - No helper, or one older than the scrub: unchanged; there is nothing to run, and the other guards still hold.
 *  - A scrub that ran and failed: withheld, in the tool's own shape, so the tool still works and nothing it printed
 *    reaches the model (fail closed without breaking every tool: the 2026-10-28 incident). */
export async function scrubbed($: EngineInterface, result: unknown): Promise<unknown> {
  let json: string
  try {
    json = JSON.stringify(result)
  } catch {
    return result
  }
  if (json === undefined || json.length < 8) return result
  if (!(await helperAtLeast($, '0.4.29'))) return helperProbeFailed ? withheld(result, NO_ANSWER) : result
  try {
    const r = await $.process.run([BIN, 'scrub', '--stdin', '--if-unlocked'], { stdin: json, timeoutMs: 10_000 })
    if (r.exitCode === 3) return result
    if (r.exitCode !== 0 || r.isStdoutTruncated) return withheld(result, `the vault check failed (exit ${r.exitCode})`)
    if (r.stdout === json) return result
    const back: unknown = JSON.parse(r.stdout)
    const sameKind = typeof back === typeof result && Array.isArray(back) === Array.isArray(result) && (back === null) === (result === null)
    return sameKind ? back : withheld(result, 'the vault check returned another shape')
  } catch (err) {
    return withheld(result, `the vault check failed (${String(err).slice(0, 80)})`)
  }
}

/** P2: a tool result through one `hushporter scrub --decoys` call (0.4.52 and later): exit 1 names a decoy it held
 *  (withheld, the user is notified by the helper), exit 0 is the result scrubbed of vault values and key shapes, locked
 *  vault or not. Anything else withholds, as `scrubbed` does. */
export async function checkedAndScrubbed($: EngineInterface, result: unknown, where: string): Promise<unknown> {
  let json: string
  try {
    json = JSON.stringify(result)
  } catch {
    return result
  }
  if (json === undefined || json.length < 8) return result
  try {
    const r = await $.process.run([BIN, 'scrub', '--stdin', '--if-unlocked', '--decoys', '--where', where], { stdin: json, timeoutMs: 10_000 })
    if (r.exitCode === 1) return withheld(result, `it held a decoy credential (${r.stdout.trim() || 'a decoy'}); the user has been notified`)
    if (r.exitCode === 3) return result   // as `scrubbed`: what a helper says when it could read nothing
    if (r.exitCode !== 0 || r.isStdoutTruncated) return withheld(result, `the vault check failed (exit ${r.exitCode})`)
    if (r.stdout === json) return result
    const back: unknown = JSON.parse(r.stdout)
    const sameKind = typeof back === typeof result && Array.isArray(back) === Array.isArray(result) && (back === null) === (result === null)
    return sameKind ? back : withheld(result, 'the vault check returned another shape')
  } catch (err) {
    return withheld(result, `the vault check failed (${String(err).slice(0, 80)})`)
  }
}

/** The text a file tool is about to write: Write's content, Edit's and MultiEdit's new strings, a notebook cell. */
export function newText(r: Record<string, unknown>): string {
  const edits = Array.isArray(r.edits) ? (r.edits as Record<string, unknown>[]).map(x => x.new_string) : []
  return [r.content, r.new_string, r.new_source, ...edits].filter((x): x is string => typeof x === 'string').join('\n')
}

/** S23: key names whose value the text holds, asked of the helper over stdin while the vault is unlocked. A locked
 *  vault, a missing helper or a timeout lets the edit through: this check adds to the vault's own rules, it is not one. */
async function vaultValuesIn($: EngineInterface, text: string): Promise<string | undefined> {
  if (text.length < 8) return undefined
  if (!(await helperAtLeast($, '0.4.13'))) return helperProbeFailed ? 'a key (the vault check could not run: the helper did not answer)' : undefined
  try {
    const r = await $.process.run([BIN, 'scan', '--if-unlocked', '--stdin'], { stdin: text, timeoutMs: 5000 })
    if (r.exitCode !== 1) return undefined
    return /^the edit: (.+)$/m.exec(r.stdout)?.[1]
  } catch {
    return undefined
  }
}

// A store read that fails counts as "on".
const isOff = async ($: EngineInterface) => {
  try {
    return (await $.store.get(OFF_KEY)) === true
  } catch {
    return false
  }
}

let active = false

async function arm($: EngineInterface): Promise<boolean> {
  if (!(await $.fs.exists(BIN))) return false
  await $.env.set('SUDO_ASKPASS', BIN)
  await $.env.set('SSH_ASKPASS', BIN)
  await $.env.set('SSH_ASKPASS_REQUIRE', 'force')
  // sudo uses askpass only when DISPLAY is set. A real display is left alone; the marker survives a hot reload.
  const display = await $.env.get('DISPLAY')
  if (display === undefined || (display === ':0' && (await $.env.get('ASKPASS_SET_DISPLAY')) === '1')) {
    await $.env.set('DISPLAY', ':0')
    await $.env.set('ASKPASS_SET_DISPLAY', '1')
  }
  return true
}

async function disarm($: EngineInterface): Promise<void> {
  // Names stay literal: the engine lists each variable a module touches.
  if ((await $.env.get('SUDO_ASKPASS')) === BIN) await $.env.set('SUDO_ASKPASS', undefined)
  if ((await $.env.get('SSH_ASKPASS')) === BIN) {
    await $.env.set('SSH_ASKPASS', undefined)
    await $.env.set('SSH_ASKPASS_REQUIRE', undefined)
  }
  if ((await $.env.get('ASKPASS_SET_DISPLAY')) === '1') {
    await $.env.set('DISPLAY', undefined)
    await $.env.set('ASKPASS_SET_DISPLAY', undefined)
  }
}

type VaultKey = { name: string; mode: string; programs: string[]; lastUsed?: string; needsRotation: boolean; stored: boolean }
type VaultEntry = { at: string; kind: string; key?: string; program?: string; outcome: string; reason?: string }
type VaultAccount = { email: string; breaches: number; withPasswords: number; items: { data: string; done: boolean }[] }
export type Finding = {
  id: string; name: string; username: string; domain?: string; reports: string[]; exposedCount: number; reusedWith: number
  breach?: string; changeURL?: string; twoFactor?: { methods: string[]; guide?: string }; deletion?: { url: string; difficulty: string }
}
export type HealthReport = { checked: string; logins: number; counts: Record<string, number>; findings: Finding[]; skipped: string[]; newFindings?: number }
export type VaultStatus = {
  unlockedUntil?: string; keys: VaultKey[]; recent: VaultEntry[]; accounts: VaultAccount[]; plaintextLeft: string[]
  health?: HealthReport; source?: string
}

/** The record the Studio pane's Vault tab reads (studio-production types VaultHealth): names and counts, never a value. */
export type VaultHealth = {
  at: number; bin: string; unlockedUntil: string | null; keys: number; source: string
  checked: string | null; logins: number; total: number; counts: Record<string, number>; skipped: string[]
  top: { id: string; title: string; user: string; chips: string[]; change: string | null; guide: string | null; twoFactor: boolean; del: { url: string; difficulty: string } | null }[]
}
const healthRef = atom({ plugin: 'hushporter', key: 'health' } as const, null as VaultHealth | null)

export function chips(f: Finding): string[] {
  return f.reports.map(r =>
    r === 'exposed' ? `Exposed ${f.exposedCount.toLocaleString('en-US')}×` : r === 'reused' ? `Reused on ${f.reusedWith + 1} sites`
      : r === 'weak' ? 'Weak' : r === 'unsecure' ? 'http://' : r === 'twoFactor' ? '2FA off' : r === 'breach' ? `Breach: ${f.breach ?? ''}` : r)
}

export function toRecord(s: VaultStatus, now: number): VaultHealth {
  const h = s.health
  return {
    at: now, bin: BIN, unlockedUntil: s.unlockedUntil ?? null, keys: s.keys.length, source: s.source ?? 'bitwarden',
    checked: h?.checked ?? null, logins: h?.logins ?? 0, total: h?.findings.length ?? 0, counts: h?.counts ?? {}, skipped: h?.skipped ?? [],
    top: (h?.findings ?? []).slice(0, 8).map(f => ({
      id: f.id, title: f.domain ?? (f.name || 'Untitled login'), user: f.username, chips: chips(f),
      change: ['exposed', 'reused', 'weak', 'breach'].some(r => f.reports.includes(r)) ? (f.changeURL ?? null) : null,
      guide: f.twoFactor?.guide ?? null, twoFactor: f.reports.includes('twoFactor'),
      del: f.deletion ? { url: f.deletion.url, difficulty: f.deletion.difficulty } : null,
    })),
  }
}

/** One line for the session prompt when logins wait: what, not which passwords. */
export function healthLine(h: HealthReport | undefined): string | undefined {
  if (!h || h.findings.length === 0) return undefined
  const fresh = h.newFindings ? ` (${h.newFindings} new since the check before)` : ''
  return `Vault health: ${h.findings.length} logins to fix${fresh}, worst ${h.findings[0]?.domain ?? h.findings[0]?.name}. ` +
    'Mention it once if relevant; the user fixes them in /vault or the Studio Vault tab.'
}

const PANE = 'hushporter'
let cache: { at: number; status?: VaultStatus } = { at: 0 }

/** Names, rules and times from the helper; never a value (the helper has no command that prints one). */
async function vaultStatus($: EngineInterface): Promise<VaultStatus | undefined> {
  const now = Date.now()
  if (now - cache.at < 3000) return cache.status
  try {
    const r = await $.process.run([BIN, 'status', '--json'], { timeoutMs: 5000 })
    cache = { at: now, status: r.exitCode === 0 ? (JSON.parse(r.stdout) as VaultStatus) : undefined }
  } catch {
    cache = { at: now, status: undefined }
  }
  if (cache.status) await update($, healthRef, () => toRecord(cache.status!, now)).catch(() => undefined)
  return cache.status
}

export function minutesLeft(until: string | undefined, now: number): number | undefined {
  if (!until) return undefined
  const m = Math.floor((Date.parse(until) - now) / 60000)
  return m > 0 ? m : undefined
}

export const span = (m: number) => (m >= 60 ? `${Math.floor(m / 60)} h ${m % 60} min` : `${m} min`)

export function ago(at: string | undefined, now: number): string {
  if (!at) return 'never'
  const s = (now - Date.parse(at)) / 1000
  if (s < 60) return 'now'
  if (s < 3600) return `${Math.floor(s / 60)} min`
  if (s < 86400) return `${Math.floor(s / 3600)} h`
  return `${Math.floor(s / 86400)} d`
}

const base = (p: string | undefined) => (p ?? '').split('/').pop() ?? ''

/** Opens the menu bar app's window; double-forked so the app outlives this call. */
async function openApp($: EngineInterface) {
  await $.process.run(['/bin/sh', '-c', `( cd / && nohup '${BIN}' app --window >/dev/null 2>&1 & ) </dev/null`], { timeoutMs: 5000 })
}

export const register: Register = on => {
  on('session.start', async ($, e, next) => {
    // Before next(e): the session's shell snapshot is taken from this environment.
    active = !(await isOff($)) && (await arm($))
    const r = await next(e)
    await $.command.register({ name: 'hushporter', description: 'sudo, ssh and git ask for passwords in a native Mac panel: status, on, off', argumentHint: '[on | off]' })
    await $.command.register({ name: 'vault', description: 'Your key vault: names, rules, recent uses and accounts to fix. open shows the Mac window, lock locks it', argumentHint: '[open | lock]' })
    return r
  })

  // S17: a key pasted into a prompt never reaches the model. It is cut out, and for a known shape the user is offered
  // Hushporter's own panel to store it (the value goes to the helper on stdin); the model sees only what happened.
  on('prompt.submit', async ($, e, next) => {
    if (!active || typeof e.text !== 'string') return next(e)
    const found = pastedKeys(e.text)
    if (found.length === 0) return next(e)
    const fromUser = ['composer', 'bridge'].includes(e.origin?.kind ?? '')
    let text = e.text
    for (const k of found) {
      let note = 'not stored'
      if (k.name && fromUser && (await helperAtLeast($, '0.4.33'))) {
        try {
          const r = await $.process.run([BIN, 'add', k.name, '--stdin'], { stdin: k.value, timeoutMs: 180_000 })
          note = r.exitCode === 0 ? `stored in the vault as ${k.name}; use it by name` : 'not stored (the panel was cancelled)'
        } catch {
          note = 'not stored (the panel did not open)'
        }
      }
      text = text.split(k.value).join(`[a key was removed here by Hushporter: ${note}]`)
    }
    return next({ ...e, text })
  })

  on('prompt.compose', async ($, e, next) => {
    const composed = await next(e)
    if (!active) return composed
    const health = healthLine((await vaultStatus($))?.health)
    const old = await tooOld($)
    const text = [NOTE, health, old && `Hushporter: ${old}. Until then its commands are refused.`].filter(Boolean).join('\n')
    return { sections: [...composed.sections, { id: 'hushporter:note', text, scope: 'session' as const }] }
  })

  on('tool.call', { tool: 'Bash' }, async ($, e, next) => {
    if (typeof e.command === 'string' && RUNS_HELPER.test(e.command)) {
      const old = await tooOld($)
      if (old) return { deny: `hushporter: refused, ${old}.` }
    }
    const why = e.tool === 'Bash' && typeof e.command === 'string' ? leakOf(e.command) : undefined
    if (why === undefined) {
      // I1: an export reaches the vault only through `hushporter import`, never through the transcript.
      if (typeof e.command === 'string' && !IMPORT.test(e.command)) {
        const files = await bashFiles($, e.command)
        if (files.why) return { deny: `hushporter: refused, this command names ${files.why}, and a password manager export among them would reach the transcript. Name the files plainly, or fewer at a time.` }
        // A glob, a `cd` or the session's folder reaches the rclone config with no word naming it (a command that
        // names it was judged by leakOf); the files the command resolves to show it.
        const conf = rcloneNames(e.command) === 0 ? files.paths.find(p => RCLONE_FILE.test(p)) : undefined
        if (conf) return { deny: `hushporter: refused, this command reaches the rclone config (${conf}) through a glob, a cd or the session's folder. It holds cloud tokens in plain text, and reading it would put them in the transcript. rclone reads it by itself, and \`rclone config redacted\` shows it with the secrets cut.` }
        // CRIT-11: also check resolved files against plain-text secrets dirs and private SSH keys.
        const srcMatch = SOURCE.exec(e.command)
        const allowSrc = Boolean(srcMatch && !DUMPS.test(srcMatch[1]))
        if (!allowSrc) {
          const sec = files.paths.find(p => isSecretsPath(p) && !isRcloneConfPath(p))
          if (sec) return { deny: `hushporter: refused, this command reaches a plain-text secrets file (${sec}). Move it into the vault and use \`${BIN} run NAME -- program\`.` }
        }
        // Preserve safe metadata/SSH-client operations (matching dequotedLeakOf:423) while blocking arbitrary readers.
        const sshAllowedProgs = new Set(['ssh', 'scp', 'sftp', 'ssh-add', 'ls', 'stat', 'chmod'])
        const allSSHExempt = shellWords(e.command.replace(/\\\n/g, ''), '~').every(seg => {
          const words = seg.map(w => (w === undefined ? '' : unescapeGlob(w)))
          let idx = 0
          while (idx < words.length && BEFORE_PROGRAM.test(words[idx] ?? '')) idx++
          const base = ((words[idx] ?? '').split('/').pop() ?? '').toLowerCase()
          return base === '' || sshAllowedProgs.has(base)
        })
        const sshKey = allSSHExempt ? undefined : files.paths.find(p => isSSHKeyPath(p))
        if (sshKey) return { deny: `hushporter: refused, this command reaches a private SSH key (${sshKey}). Sign through \`${BIN} ssh-agent\` instead.` }
        const exp = exportNameIn(e.command) ?? (await exportIn($, files.paths, true))
        if (exp) return { deny: `hushporter: refused, this command touches a password manager export (${exp}); reading it would put every password in it into the transcript. Import it instead: \`${BIN} import FILE\`.` }
      }
      return next(e)
    }
    return { deny: `hushporter: refused, this command ${why}, which would put a secret in the transcript. Give the key to the program with \`${BIN} run NAME -- program\`, or ask the user.` }
  })

  // Clipboard tools of any MCP server (computer use has read_clipboard): same reason as pbpaste.
  on('tool.call', { tool: /(?:read|get|paste)[_-]?clipboard|clipboard[_-]?(?:read|get|paste)/i }, async () =>
    ({ deny: `hushporter: refused, reading the clipboard could hand over a key the user just copied. Use keys by name with \`${BIN} run NAME -- program\`.` }) as never)

  // S29: every tool's result, whatever the tool, goes through the vault's scrubber while the vault is unlocked: a key
  // printed by any command, file or MCP server comes back as [secret NAME]. A scrub that fails withholds the result.
  on('tool.call', { tool: /.*/ }, async ($, e, next) => {
    // N9: nothing legitimate ever uses a decoy, so a call that carries one is stopped and the user is told.
    const sent = active ? await decoyIn($, e, `the input of ${e.tool}`) : undefined
    if (sent) return { deny: `hushporter: stopped, this call uses a decoy credential (${sent}) the user planted to catch misuse. The user has been notified. Do not retry it.` }
    const result = await next(e)
    if (!active) return result
    // P2: from 0.4.52 one helper call does both, the decoy check and the scrub.
    if (await helperAtLeast($, '0.4.52')) return checkedAndScrubbed($, result, `the result of ${e.tool}`)
    if (helperProbeFailed) return withheld(result, NO_ANSWER)
    const seen = await decoyIn($, result, `the result of ${e.tool}`)
    if (seen) return withheld(result, `it held a decoy credential (${seen}); the user has been notified`)
    return scrubbed($, result)
  })

  // Every file tool, not only Read: Grep prints matching lines, Edit and Write echo what they touch.
  for (const tool of ['Read', 'Grep', 'Glob', 'Edit', 'MultiEdit', 'Write', 'NotebookEdit'] as const) {
    on('tool.call', { tool }, async ($, e, next) => {
      const r = e as Record<string, unknown>
      const hit = [r.file_path, r.path, r.notebook_path, tool === 'Glob' ? r.pattern : undefined].find(p => typeof p === 'string' && (isSecretsPath(p) || SECRETS_DIR.test(p)))
      const key = [r.file_path, r.path, r.notebook_path].find(p => typeof p === 'string' && isSSHKeyPath(p))
      if (key !== undefined) {
        return { deny: `hushporter: refused, ${String(key)} is a private SSH key and reading it would put it in the transcript. Sign through the guarded agent instead: \`${BIN} ssh-agent\`, then SSH_AUTH_SOCK=~/.local/state/hushporter/ssh-agent.sock.` }
      }
      if (hit !== undefined && isRcloneConfPath(String(hit))) {
        return { deny: `hushporter: refused, ${String(hit)} names the rclone config, which holds cloud tokens in plain text; reading it would put them in the transcript. rclone reads it by itself, and \`rclone config redacted\` shows it with the secrets cut.` }
      }
      if (hit !== undefined) {
        return { deny: `hushporter: refused, ${String(hit)} holds plain-text secrets and reading it would put them in the transcript. Use \`${BIN} run NAME -- program\`, or ask the user to move it into the vault.` }
      }
      // I1: password manager exports, by name for every file tool and by their first 4 KB for Read.
      // A Grep pattern is the text searched for, not a path; a Glob pattern is a path.
      const named = [r.file_path, r.path, r.notebook_path, tool === 'Glob' ? r.pattern : undefined].filter((p): p is string => typeof p === 'string')
      const exp = await exportIn($, named, tool === 'Read' || tool === 'Grep')
      if (exp) return { deny: `hushporter: refused, ${exp}; reading it would put every password in it into the transcript. Import it instead: \`${BIN} import FILE\`.` }
      const held = await vaultValuesIn($, newText(r))
      if (held) return { deny: `hushporter: refused, this edit would write the value of ${held} into ${String(r.file_path ?? r.notebook_path ?? 'the file')}. Read the key by name at run time instead (\`${BIN} run NAME -- program\`).` }
      return next(e)
    })
  }

  on('command.run', { command: 'hushporter' }, async ($, e) => {
    const word = String(e.args ?? '').trim()
    if (word === 'off') {
      await $.store.set(OFF_KEY, true)
      await disarm($)
      active = false
    } else if (word === 'on') {
      await $.store.set(OFF_KEY, false)
      active = await arm($)
    } else if (word !== '') return { text: 'expects nothing (the status), on or off' }
    if (await isOff($)) return { text: 'off: sudo in Claude fails at once, as it does without Hushporter' }
    if (!active && !(await $.fs.exists(BIN))) return { text: `not installed: run install.sh from the Hushporter checkout (puts the helper root-owned at ${BIN})` }
    return { text: 'on: sudo, ssh and git ask in a native Mac panel; the password goes straight to the program' }
  })

  on('command.run', { command: 'vault' }, async ($, e) => {
    const word = String(e.args ?? '').trim()
    if (!(await $.fs.exists(BIN))) return { text: `not installed: run install.sh from the Hushporter checkout` }
    if (word === 'open') {
      await openApp($)
      return { text: 'Vault window opened on your Mac' }
    }
    if (word === 'lock') {
      await $.process.run([BIN, 'lock'], { timeoutMs: 5000 })
      cache.at = 0
      $.ui.invalidate('ui.render')
      return { text: 'Vault locked' }
    }
    if (word !== '') return { text: 'expects nothing (the pane), open or lock' }
    await $.ui.open({ id: PANE, title: 'Vault' }).catch(() => undefined)
    const s = await vaultStatus($)
    const m = minutesLeft(s?.unlockedUntil, Date.now())
    return { text: s ? `**${m ? `Unlocked, ${span(m)} left` : 'Locked'}** · ${s.keys.length} keys: ${s.keys.map(k => k.name).join(', ') || 'none yet'}` : 'Vault status unavailable' }
  })

  on('ui.render', { component: 'Pane', requestId: PANE }, async ($, e) => {
    const { Box, Text, Button } = $.ui.resolve(e)
    const s = await vaultStatus($)
    if (!s) return <Text dimColor>Vault status unavailable. Is Hushporter installed? /hushporter says.</Text>
    const now = Date.now()
    const m = minutesLeft(s.unlockedUntil, now)
    const hr = s.health
    const glyph = (k: VaultKey): [string, string] =>
      !k.stored || k.needsRotation ? ['◐', 'warning'] : k.mode === 'ask' || k.programs.length === 0 ? ['○', 'subtle'] : ['●', 'success']
    const rule = (k: VaultKey) =>
      !k.stored ? 'no value stored yet' : k.needsRotation ? 'older than 180 days, rotate it'
        : k.mode === 'ask' ? 'asks every time' : k.programs.length ? `automatic for ${k.programs.map(base).join(', ')}` : 'asks until you approve a program'
    return (
      <Box flexDirection="column" rowGap={1}>
        <Box flexDirection="row" justifyContent="space-between" alignItems="center">
          <Box flexDirection="row" columnGap={1}>
            <Text bold color="inverseText" backgroundColor={m ? 'success' : 'subtle'}>{m ? ' UNLOCKED ' : ' LOCKED '}</Text>
            <Text bold>Vault</Text>
            <Text dimColor>{m ? `${span(m)} left` : 'Touch ID on next use'}</Text>
          </Box>
          <Box flexDirection="row" columnGap={1}>
            <Button key="open" label="Open on Mac" onPress={async () => { await openApp($) }} />
            {m ? <Button key="lock" label="Lock" onPress={async () => { await $.process.run([BIN, 'lock'], { timeoutMs: 5000 }); cache.at = 0; $.ui.invalidate('ui.render') }} /> : null}
          </Box>
        </Box>
        <Box flexDirection="column">
          <Box flexDirection="row" columnGap={1}><Text bold dimColor>KEYS</Text><Text dimColor>{String(s.keys.length)}</Text></Box>
          {s.keys.length === 0 ? <Text dimColor>None yet. Open on Mac and add one; Claude only ever sees its name.</Text> : null}
          {s.keys.map(k => {
            const [g, tone] = glyph(k)
            return (
              <Box key={`k${k.name}`} flexDirection="row" columnGap={1} width="100%">
                <Text color={tone}>{g}</Text>
                <Box flexShrink={0}><Text bold>{k.name}</Text></Box>
                <Box flexGrow={1} flexShrink={1} minWidth={0} overflow="hidden"><Text dimColor wrap="truncate-end">{rule(k)}</Text></Box>
                <Box flexShrink={0}><Text dimColor>{ago(k.lastUsed, now)}</Text></Box>
              </Box>
            )
          })}
        </Box>
        {s.recent.length ? (
          <Box flexDirection="column">
            <Text bold dimColor>RECENT</Text>
            {s.recent.slice(0, 5).map((r, i) => (
              <Box key={`r${i}`} flexDirection="row" columnGap={1} width="100%">
                <Text color={r.outcome === 'allowed' ? 'success' : r.outcome === 'refused' ? 'error' : 'warning'}>●</Text>
                <Box flexGrow={1} flexShrink={1} minWidth={0} overflow="hidden">
                  <Text wrap="truncate-end">{[r.key, base(r.program) || r.kind, r.outcome].filter(Boolean).join(' · ')}</Text>
                </Box>
                <Box flexShrink={0}><Text dimColor>{ago(r.at, now)}</Text></Box>
              </Box>
            ))}
          </Box>
        ) : null}
        <Box flexDirection="column">
          <Box flexDirection="row" justifyContent="space-between" alignItems="center">
            <Box flexDirection="row" columnGap={1}>
              <Text bold dimColor>HEALTH</Text>
              <Text dimColor>{hr ? `${hr.findings.length} logins to fix · checked ${ago(hr.checked, now)} ago · ${hr.logins} logins` : 'no check yet'}</Text>
            </Box>
            <Button key="check" label="Check now" onPress={async () => { await $.process.run([BIN, 'check', '--quiet'], { timeoutMs: 300_000 }).catch(() => undefined); cache.at = 0; $.ui.invalidate('ui.render') }} />
          </Box>
          {hr ? (
            <Text dimColor>{[['exposed', 'exposed'], ['reused', 'reused'], ['weak', 'weak'], ['unsecure', 'on http://'], ['twoFactor', '2FA off'], ['breach', 'in a breach']].map(([k, l]) => `${hr.counts[k] ?? 0} ${l}`).join(' · ')}</Text>
          ) : null}
          {(hr?.findings ?? []).slice(0, 6).map(f => (
            <Box key={`f${f.id}`} flexDirection="row" columnGap={1} width="100%">
              <Text color={f.reports.includes('exposed') || f.reports.includes('breach') ? 'error' : 'warning'}>●</Text>
              <Box flexShrink={0}><Text bold>{f.domain ?? (f.name || 'Untitled login')}</Text></Box>
              <Box flexGrow={1} flexShrink={1} minWidth={0} overflow="hidden"><Text dimColor wrap="truncate-end">{chips(f).join(' · ')}</Text></Box>
            </Box>
          ))}
          {hr && hr.findings.length ? <Text dimColor>Open on Mac to fix them: change-password pages, 2FA guides, account deletion. You change passwords in your browser.</Text> : null}
          {hr?.skipped.map((x, i) => <Text key={`sk${i}`} color="warning" wrap="truncate-end">{`◐ Not checked: ${x}`}</Text>)}
        </Box>
        {s.plaintextLeft.length ? <Text color="warning">{`◐ ${s.plaintextLeft.length} plain-text files left in ~/.secrets`}</Text> : null}
      </Box>
    )
  })
}
