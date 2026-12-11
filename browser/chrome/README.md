# Hushporter login fill (Chrome extension, N7)

Lets an agent log your browser in to a site without ever seeing the password. The agent runs
`hushporter fill NAME`; Hushporter's own panel asks for Touch ID; this extension then fills the username, password
and one-time code into the front tab, but only if that tab is on the login's own site over HTTPS. The agent learns
which fields were filled and on which origin, nothing else.

## Set up (once)

1. `hushporter browser install` registers the native host with Chrome.
2. Open `chrome://extensions`, turn on Developer mode, click Load unpacked and pick
   `/usr/local/libexec/hushporter/browser/chrome` (Cmd-Shift-G in the folder dialog). That is the root-owned copy
   `install.sh` puts there, so no script can change what fills your passwords. Loaded from this repo before 0.4.52?
   Remove it and load the installed copy.
3. Add a login: `hushporter add GITHUB_LOGIN` (paste the password into Hushporter's panel), then
   `hushporter rule GITHUB_LOGIN login https://github.com your-username`. For a one-time code, store its base32
   secret as another key and name it: `... login https://github.com you GITHUB_TOTP`.

## What it will not do

- Fill a page on any other host (`github.com.evil.test`, `evilgithub.com`), over plain HTTP, or inside a frame. The
  page checks its own address again right before it fills, in case the tab moved on after the first check.
- Talk to anything but Hushporter's installed host started by Chrome: the host refuses to run otherwise, and
  `hushporter fill` checks who holds its socket (Chrome's signature included) before it sends anything.
- Fill without your Touch ID for that request.
- Send a value back to the agent, keep one, or read anything from the page.
