# RotorBar

A menu bar app for rotor's inbox. Rotation is asynchronous: rotor queues what only you can do (paste a new key, download a
file, delete an old key, supply a provider's admin key once) and RotorBar shows it, so nothing waits on a page that
opened while you were away.

- Menu bar icon: a key, with the number of things waiting when there are any.
- Panel: each job's summary (with **Deploy now** when something is ready), then each task with its steps, an
  **Open page** button (https only), and the right answer box: paste a key, "I've downloaded it", or "Done". Every task
  can be skipped. Each answer's result shows inline.
- A task marked **One-time setup** asks for a provider's admin key (OpenAI's, for now) in the same secure box. rotor
  checks it, keeps it only in Keychain, and from then on rotates that provider's keys with no clicks.
- A native notification (no sound) when the count goes up. Refreshes every 60 s, when the panel opens and after every action.

Every minute it also runs `rotor tick`, which deploys ready keys and notices an old key that is now refused.

RotorBar only runs the `rotor` CLI (`rotor inbox --json`, `inbox submit|done|skip|apply`, `tick`), through `/bin/zsh -lc`.
Ids are checked against `^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)?$` first. A pasted key goes only to rotor's stdin, never argv,
and is never logged.

```bash
./build.sh            # builds build/RotorBar.app (ad-hoc signed) and runs the self-test
./build.sh --install  # also copies it to ~/Applications
```

- `ROTOR_BIN` overrides the rotor path (default: `~/.local/bin/rotor`, `/opt/homebrew/bin/rotor` or `/usr/local/bin/rotor`, else `rotor` on your login shell's PATH).
- `RotorBar --selftest fixtures/inbox.json` decodes the contract from a file, prints `jobs=N tasks=M` and exits, with no UI.
  A decode error exits non-zero. `fixtures/inbox.json` is the contract's example, with no real values.
- Needs macOS 13+. It is an agent app (no Dock icon); quit it from the panel.

## Demo

`./demo.sh` launches the built app against a stand-in for the rotor CLI that serves `fixtures/inbox.json` and
accepts every action, so you can see (and screenshot) the app without any setup. Nothing real is read or changed.

## Screenshots

`RotorBar --render <inbox.json> <out.png> [--pasted TEXT] [--result TASK=MESSAGE] [--dark]` draws the panel for an inbox
file into a PNG at 2x, in an offscreen window (no screen recording permission, nothing run or changed).
`docs/rotorbar.png` was made this way from the demo.
