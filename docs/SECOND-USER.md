# Running agents as a second macOS user (N14)

Hushporter keeps key values away from agents. A second macOS user also keeps agents away from everything else that
is yours: your files, your browser profile, your ssh-agent and keychain, your other sessions. An agent that runs as
`agent` can only reach what you hand it.

## What it protects and what it does not

| With a second user | Without one |
| --- | --- |
| The agent cannot read your home folder, browser cookies, `~/.ssh`, other projects | It can, unless a guard refuses each read |
| It cannot talk to your ssh-agent, your keychain or your GUI session | It can, through your sockets and session |
| A runaway command can only damage the agent's own files | It can damage anything you own |

It does not stop the agent reaching the network, and the project folder you share with it is open to it.

## Set it up (about ten minutes, needs your admin password)

1. Close the gap in your own home folder first. macOS puts every standard user in the `staff` group, and a home
   folder of mode 750 lets any of them list it and read what is group or world readable:

   ```bash
   chmod 700 ~
   ```

2. Create the user (standard, not admin). Pick its password in the panel macOS shows; it never goes through Claude:

   ```bash
   sudo sysadminctl -addUser agent -fullName "Agent" -password - -home /Users/agent
   ```

   `-password -` makes sysadminctl ask for the password on the terminal.

3. Share one project with it through a group, not by opening your home:

   ```bash
   sudo dseditgroup -o create -r "Shared with agent" agentshare
   sudo dseditgroup -o edit -a "$USER" -t user agentshare
   sudo dseditgroup -o edit -a agent -t user agentshare
   sudo mkdir -p /Users/Shared/agent-work && sudo chown "$USER:agentshare" /Users/Shared/agent-work && sudo chmod 2770 /Users/Shared/agent-work
   ```

   Clone or copy the project into `/Users/Shared/agent-work`. Keep it out of your home.

4. Run the agent as that user, in its own login (Fast User Switching), or from your terminal:

   ```bash
   sudo -u agent -i
   cd /Users/Shared/agent-work/PROJECT && claude
   ```

5. Give it keys through Hushporter, not files: install Hushporter for the `agent` user too (its vault is its own), or
   run the gate in your session and give the agent only the gate's address and placeholders (`hushporter gate --relay`
   with a consumer token, S15 and S20).

## Check it (run as the agent user)

```bash
scripts/isolation-check /Users/YOURNAME
```

It tries each way out and prints one line per check: your home listed, your project read, your Hushporter state
read, your ssh-agent and gate sockets reached. Every line must say `blocked`. It prints `ISOLATION PASS` only when
all do, and it fails rather than passes when a check could not run.
