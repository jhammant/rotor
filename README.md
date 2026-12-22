# rotor

**Rotate a leaked secret everywhere it lives, prove the new one works, then kill the old one.**

When a platform that holds your environment variables is breached, every key in it has to be replaced, and each key
is usually copied into more places than you remember. A hosted app, its worker, a GitHub Actions secret, an `.env` on
a server, a container on that server, a job runner, your laptop. Rotating by hand means finding every copy, pasting the
new value into each one, redeploying, hoping nothing still holds the old one, and only then revoking it. Miss one copy
and that app breaks the moment you revoke.

rotor does that loop for you:

1. **Finds every copy by value, not by name.** It fingerprints every variable on Railway, every env and JSON file it
   is told to scan on this machine and on your servers (over ssh, including root-only files and files inside
   containers), and your Claude Code MCP config, then matches the secret's fingerprint. A copy under a different
   variable name, or in a cron job's config nobody remembers, is still found.
2. **Creates the new value**, through the provider's API where one exists (AWS IAM, Twilio, Clerk, Clerk webhooks,
   OpenAI after a [one-time setup](#one-time-setup), and your apps' own secrets). Where there is no API (Stripe, Google
   OAuth, GitHub App keys, Discord webhooks, and others), it queues a task: you open the page, create the key and paste
   it into the Rotor menu bar app. Nothing times out, so you can do it whenever suits.
3. **Checks the new value before writing it anywhere:** it works with the provider, and it belongs to *the same
   account* as the old one, so a valid key from someone else's account can't slip in.
4. **Writes it everywhere at once,** then redeploys each Railway service once and recreates the docker compose
   services that were running with the old value.
5. **Proves the switch:** it reads every copy back and checks the running containers' environment. Optionally it calls
   your app with the new key, which must be accepted, and the old one, which must be refused.
6. **Retires the old value only when all of that passed.** For keys made by hand it waits until the provider
   refuses the old key, so you know you really deleted it.

`rotor audit` runs on a schedule. It flags apps quietly running on a key the provider now refuses, leaked keys that
still work, keys older than 90 days, and secrets nobody has registered.

rotor was built for exactly this clean-up after Railway's October 2026 breach, across Railway, a home server, containers
on it and a laptop. It is v0.1: it works and is tested on that kind of setup, but it is young.

## What's different

Other tools in this space: [rotate-cli](https://rotate-cli.crafter.run/docs) has many more provider integrations, and
[vercel-rotate](https://www.pkgstats.com/pkg:vercel-rotate) is built around Vercel. Pick whichever fits. rotor's
angle is a mix of hosted and self-hosted machines, and proving each step:

- It discovers copies by fingerprint across PaaS variables **and** your own servers and containers, rather than by
  known variable names on known platforms.
- It restarts only the compose services that are actually running with the old value.
- It verifies by reading every copy back, and can check that the new key is accepted and the old one refused by the
  live service.
- It refuses a click-through key that belongs to a different account from the old one.
- Click-through keys are asynchronous: a queue and a menu bar app, not a terminal prompt that times out.
- It ships a [Claude Code skill](skill/SKILL.md), so an agent can audit, plan and queue rotations without ever seeing
  a secret value.

## Install

macOS is the supported platform: Keychain holds pending values, and the Rotor app is a macOS menu bar app. Python 3.11+.

```bash
pipx install "rotor-secrets[aws,github] @ git+https://github.com/jhammant/rotor"
# or, from a clone:
git clone https://github.com/jhammant/rotor && ln -s "$PWD/rotor/bin/rotor" ~/.local/bin/rotor
pip install pyyaml boto3 "pyjwt[crypto]"
```

`boto3` is only needed for AWS keys, and `pyjwt[crypto]` only for GitHub App keys. Depending on where your secrets live,
rotor also uses:
- the Railway CLI's login;
- `gh` for GitHub Actions secrets;
- your default AWS profile, with IAM rights;
- the Clerk CLI;
- ssh keys to your servers, with passwordless sudo where files are root-only.

## Quick start

```bash
mkdir -p ~/.config/rotor && chmod 700 ~/.config/rotor
cp config.example.yaml ~/.config/rotor/config.yaml        # your hosts and where to scan
cp registry.example.yaml ~/.config/rotor/registry.yaml    # your secrets: how each is rotated, where it's read from
rotor check                 # does each registered secret's current value still work?
rotor where openai          # every copy of one secret, and what rotating it would touch
rotor queue --leaked        # queue every secret marked leaked: true
rotor inbox                 # what's waiting for you (or use the Rotor app)
rotor tick                  # deploy what's ready, notice retired keys (run this every few minutes)
rotor sitting               # or do the leaked keys one at a time, with a check on the app after each
```

The registry holds no values, but it is a map of your infrastructure: keep it private, out of any repo.

To schedule it, run `rotor tick` every 5 minutes and `bin/audit-job.sh` weekly, with launchd, cron or anything else.
The Rotor app also runs a tick every minute while it's open.

### A guided sitting

After a breach the hard part is the order, and knowing each app survived. `rotor sitting` reads the last audit and takes
the leaked keys one at a time, in the order you set under `sitting:` in `config.yaml`
(see [config.example.yaml](config.example.yaml)):

```bash
bin/audit-job.sh            # a fresh audit, saved where the sitting looks for it (or pass --audit FILE)
rotor sitting --plan        # print the order and what it leaves out; touches nothing
rotor sitting               # go through it, in your own terminal
```

For each key it:

1. runs the app's check, and starts nothing if the app is already broken;
2. prints every place the new value goes, the page to open and what to click, and takes the new key at a hidden prompt;
3. deploys it, runs the check again and looks for any copy still holding the leaked value;
4. only then tells you how to delete the old key, asks the provider whether it's really gone, and runs the check once more.

A key counts as done only when the leaked value is dead. Where rotor has no way to ask the provider, it asks you. There
are two exceptions. With a provider that has a grace period (Clerk), the old key expires by itself and rotor prints when.
With a `previous:` entry, the app accepts the old value for the hours set there, and rotor reminds you to take it out.

A failed check stops the sitting. Run it again to carry on: finished keys are skipped, and a half-done key comes first
and continues from where it stood, even if a newer audit no longer lists it. If a finished key leaks again later, remove
its entry from `~/.local/state/rotor/sitting.json` to put it back in the order.

If the app breaks on the new key, you can put the old value back. While the key is unfinished the next sitting sees that,
tells you not to delete the old key, and starts the key again with another new value.

An app that wasn't restarted still runs on the old key, so its check passes until that key is deleted. rotor redeploys
Railway services and recreates compose services. The sitting asks you about anything else before you delete the old key:
copies in other files, a deploy rotor couldn't confirm, and any deployed key you come back to later.

- **Checks** are data: an https page, the status it must answer and, optionally, text it must contain. With no check,
  you're asked to look at the app yourself.
- **Only keys you put in `order:` are ever started.** Keys under `needs_decision:`, and entries with `confirm:`, are
  listed separately. So is any leaked key you haven't placed yet.
- **`hours: "21:00-07:00"`** keeps a key for a quiet time; the sitting goes on to the next one. A new key pasted after the
  hours have closed isn't used. A key that is already deployed is finished off at any hour.
- **A key queued outside the sitting** that is ready to deploy stops the sitting before it changes anything, because the
  next deploy would take that key along without its check. A key rotated after the audit is listed, not rotated again.
- Automatic providers retire the old value as part of the deploy, before the sitting's check runs. To make rotor hold
  the old value back when the app is unwell, put the page under the entry's `health:` in the registry too.

`rotor propose` drafts registry entries for the unregistered Railway secrets in the same audit. It works from their
names only, so check each draft and fill in the gaps before you use it.

### The Rotor app

```bash
cd apps/RotorBar && ./build.sh --install     # builds and ad-hoc signs ~/Applications/RotorBar.app
./demo.sh                                    # try it on sample data first: nothing real is read or changed
open ~/Applications/RotorBar.app             # the real thing
```

<img src="docs/rotorbar.png" alt="The Rotor menu bar app with a key waiting to be pasted" width="380">

A key icon in the menu bar shows how many things need you. Each task has three parts:
- an **Open page** button;
- what to click;
- a password-style field for the new key, or a button that picks up a downloaded key file.

The value goes to rotor on stdin. It never touches the clipboard or a command line. When everything is in, rotor
deploys, and a "delete the old key" task follows for each one.

### One-time setup

Some providers make and delete keys only through an admin API, which needs an admin credential. You supply that
credential once, and from then on rotor rotates that provider's keys with no page to open and nothing to paste.
OpenAI is the first: its dashboard can't be automated, but its Admin API can create and delete project keys.

```bash
rotor setup openai-admin    # paste the admin key when asked (or pipe it in); it is read from stdin, never an argument
rotor setup --list          # which admin credentials are stored, by name
```

You don't have to do it up front. Queue an OpenAI key without it and the Rotor app shows one **One-time setup** task
(however many keys need it), with the page that creates the admin key and a paste box. rotor checks the key with a
read-only call, stores it, and the waiting keys deploy like any automatic one.

An admin credential is powerful, so rotor keeps it only in the macOS Keychain (`rotor/admin/<name>`). It is never
written to the registry, a job file or a log, and it is only ever sent to the API it belongs to.

## Places

| Place | What it is |
|---|---|
| `railway:<project>/<service>/<environment>:<VAR>` | A Railway variable. Reference variables (`${{other.VAR}}`) are left alone; they follow their source. |
| `local:<path>:<KEY>` | An env file (`KEY=value`) or a JSON file (`dotted.key`) on this machine. |
| `<host>:<path>:<KEY>` | The same on a host from `config.yaml`, over ssh, as root with `sudo: true`, inside its container if it has one. |
| `github:<owner>/<repo>:<NAME>` | A GitHub Actions secret (write-only, so list it under `also:`). |
| `keychain:<service>` | A macOS Keychain password, for a value a person needs. |
| `mcp:<server>:<VAR>` | An env var of a Claude Code MCP server in `~/.claude.json`. |

## Providers and checks

| Provider | How the new value is made |
|---|---|
| `random` | Your app's own secret: a new random value. |
| `aws_access_key`, `aws_ses_smtp` | A new IAM access key (or SES SMTP login). The old key is switched off, not deleted. |
| `twilio` | A secondary auth token, promoted after the deploy. |
| `clerk` | Clerk's Platform API, with a grace period on the old key. |
| `clerk_webhook` | Rotates a Clerk webhook's signing secret in Svix. |
| `openai` | Automatic after a one-time admin key (`rotor setup openai-admin`). A new service-account key in the old key's project, through OpenAI's Admin API; the old key is deleted once the new one is verified. |
| `handoff` | Anything with a web page: you create the key, rotor does the rest. |

**Checks** prove a key works with read-only or deliberately invalid requests:
- aws, ses_smtp, twilio, clerk, stripe, openai, anthropic, openrouter, perplexity, elevenlabs, resend, posthog,
  sendgrid, discord, google_oauth_client, github_oauth_client, github_app_key, turnstile, smtp, http_bearer.

**Same-account checks** exist for Stripe, Clerk, Discord, AWS, ElevenLabs and PostHog. The `openai` provider checks
the project instead: the new key must be listed in the old key's project.

OpenAI lists keys only in redacted form (their start and last few characters). rotor acts on a key only when exactly
one listed key matches. If none or several do, it stops before creating anything, or leaves you a "delete the old
key" task saying why, rather than guess.

The full registry field reference is in [skill/SKILL.md](skill/SKILL.md), and [registry.example.yaml](registry.example.yaml)
shows each kind.

## Security model

- **Values are never printed, logged or put on a command line.** They travel on stdin, including to remote hosts,
  where the script and its data go over ssh's stdin. Keychain writes use `security -i`.
- **Fingerprints are keyed** (an HMAC with a random per-install key), so a fingerprint in a log or on screen can't be
  used to test password guesses.
- **Pending values** are kept in Keychain between "you pasted it" and "it's deployed and verified". A sitting also keeps
  the leaked value there until it is known to be dead. Logs and job files hold only stages, messages and fingerprints.
- **Admin credentials** (see [One-time setup](#one-time-setup)) live only in Keychain, are read from stdin, are
  checked with a read-only call before they are stored, and are sent only to their own provider's API.
- **File edits are safe:**
  - an edit refuses values that would break out of their line;
  - files are swapped in atomically, keeping owner and mode;
  - backups go to a private directory (`~/.local/state/rotor/backups`, and `~/.rotor-backups` on hosts), never beside
    the file; `rotor prune-backups` removes them.
- **Fail-closed:** if any host, Railway service or file can't be read, a rotation stops before changing anything,
  because a copy it couldn't see would be left on a dead key. Nothing is retired unless every copy was written and
  verified.
- **Credentialed HTTP** goes over https only and never follows redirects.
- **Trust boundaries:**
  - The registry and config are trusted input, like code: they decide where secrets are written and which hosts
    rotor logs into.
  - With `sudo: true`, rotor runs a Python script as root on that host. That script is `rotor/agent.py`, sent over
    ssh each time, standard library only.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Limitations

- macOS only for now. Linux needs a secret store in place of Keychain, and the app is macOS-only.
- Hosted platforms: Railway only so far. Vercel, Render, Fly.io and Netlify places would be welcome.
- A key with no provider API stays a click-through each time. Stripe secret keys, Google OAuth client secrets and
  GitHub App keys have no API anywhere.
- More API providers (ElevenLabs service accounts, Resend, OpenRouter provisioning keys, Discord via a bot, Cloudflare
  Turnstile) would turn more click-throughs into one-time setups, the way OpenAI's admin key does.
- The `openai` provider is new and was built against OpenAI's API reference with a stand-in API; try it on one
  unimportant key first.

## Development

```bash
python3 -W error::ResourceWarning -m unittest discover -s tests      # no network, no real files outside temp dirs
cd apps/RotorBar && ./build.sh                                       # builds the app and runs its self-test
```

## License

MIT. See [LICENSE](LICENSE).
