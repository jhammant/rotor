---
name: key-rotation
description: Rotate API keys, tokens, passwords and signing secrets everywhere they're used, with the rotor CLI. Use when the user says rotate/roll/replace a key or secret, a key leaked or a provider was breached, asks where a secret is used, wants a secrets audit, or an app starts failing auth (401/403) and its key may be dead. Covers Railway, remote hosts over ssh (env and JSON files, docker compose services, containers), this machine's .env files, GitHub Actions secrets, macOS Keychain and Claude MCP config.
---

# Key rotation with rotor

`rotor` (on the PATH; settings in `~/.config/rotor/config.yaml`, secrets described in `~/.config/rotor/registry.yaml`) finds every copy of a secret by fingerprint, creates the new value
(through the provider's API, or a one-click handoff where no API exists), writes it everywhere, redeploys or restarts
what uses it, checks the running software picked it up, and retires the old value. It never prints values.

Rotation is asynchronous. Claude never waits on the user's clicks: it **queues** a job, the user supplies the
click-through keys whenever they are free (the RotorBar menu bar app, or `rotor inbox`), and **`rotor tick`** deploys what is ready.
`rotor rotate --go` is only for automatic providers (or `--interactive`, when the user is at the keyboard).

## Commands

| Command | What it does |
|---|---|
| `rotor audit` | What needs doing: keys the provider now refuses (broken apps), leaked keys still live, keys over 90 days old, unregistered secrets. Start here. |
| `rotor check [id...]` | Does each registered secret's current value still work? About 30 s for everything. |
| `rotor where <id>` | Every copy of that secret and what rotating it would touch. Same as a dry run. Stops if a host or Railway service couldn't be read (`--partial` shows what was found anyway). |
| `rotor queue <id> [<id> ...]` or `rotor queue --leaked` | Plan everything once and create a **job**. Click-through (`handoff`) keys wait for the user in the inbox; automatic ones are ready. Unknown, already-queued and `confirm:` entries are skipped with a reason. Never opens a page, creates a value or deploys. Takes `--confirmed`, `--accept-suspects`, `--accept-unverified-account`, `--reason`. |
| `rotor inbox [--json]` | What needs the user: each job with its status and one-line summary, and the tasks (give a new key, delete an old key). `--json` is the contract the RotorBar app reads. |
| `rotor inbox submit <task>` / `done <task>` / `skip <task>` / `apply <job>` | What the app does for the user, one `{"ok", "message"}` line each. `submit` reads the new key from **stdin** (never an argument), or takes `--latest-download` for a key file. `done` confirms the old key is gone. `apply` deploys what is ready without waiting for the rest. |
| `rotor tick` | One pass: deploy every job that has ready keys and nothing outstanding (or that `apply` was pressed on), notice old keys that are now refused, prune jobs finished 30+ days ago. Exits quietly if a rotation or tick is already running. |
| `rotor rotate <id> [<id> ...] --go` | Rotate automatic-provider secrets in one run: one scan, one deploy per service, old values retired last. Without `--go` it's a dry run. Refuses `handoff` entries ("go through `rotor queue`") unless `--interactive`, which opens their pages and watches the clipboard. |
| `rotor rotate --leaked --go` | Every registry entry marked `leaked: true`, in registry order. `confirm:` entries are listed as skipped unless `--confirmed`. |
| `rotor list` | Registered secrets, automatic or click, last rotated. |
| `rotor inventory [--unregistered]` | Every secret-looking value grouped by fingerprint, with where it lives. |

`rotate` options: `--interactive` (allow click-through keys here), `--no-open` (don't open the page), `--from-clipboard`
(new key already copied), `--keep-old` (don't retire yet), `--confirmed` (the entry's `confirm:` condition is met),
`--timeout N` (seconds to wait for a click),
`--accept-suspects` (retire although same-named GitHub secrets weren't confirmed), `--accept-unverified-account` (take a
clicked-through key even if rotor can't tell which account it is from; use only when you made the key yourself).

## How to run a rotation

1. `rotor where <id>` (or a dry run of `rotor rotate <id> <id> ...`): read the plan. Look for `?` lines: GitHub secrets with the same name that rotor can't read.
   If one holds this secret, add it under `also:` in `registry.yaml` first.
2. Queue everything in one job: `rotor queue <id> <id> ...` (or `--leaked`). It plans once, prints each plan and the skips
   with reasons, and prints the job id and a summary such as "3 keys need you, 2 ready to deploy". It touches nothing.
   Prefer one job over several: each Railway service redeploys once for the whole job, and nothing is retired until every
   key is verified.
3. Tell the user in one line what is waiting ("3 keys need you in the Rotor app"), then stop. Don't open pages, don't poll
   their clipboard, don't wait for them. RotorBar shows a task per key with the page, what to click, and a paste box (or a
   button that takes the newest downloaded key file). Each key is checked on submit (shape, the provider's own check,
   same account as the old key) and kept in Keychain, never in the job file.
4. Deploying happens in `rotor tick`: it starts by itself when the last waiting key is supplied, when the user presses
   "Deploy now" (`inbox apply`), and every time the app runs a tick. Automatic providers only create their new
   value then, so Clerk's grace clock starts when the deploy does. To start it yourself run `rotor tick` with
   `run_in_background: true` (Railway's Hobby build queue can hold a deploy for 15 minutes; don't poll, wait for the
   notification), then read `rotor inbox`; the tick's own output is in `~/.local/state/rotor/tick.log`.
5. After the deploy each key ends in one stage: **done** (verified, old value retired), **retire** (a click-through key,
   deployed and verified: the user deletes the old key on the provider's page, and a tick marks it done once the provider
   refuses it), **kept** (deployed but a problem stands, the message says which; the old value is left working), **skipped**
   or **failed** (the old key is untouched). Report the summary line from `rotor inbox` and any message on a kept or
   failed key. For a kept key fix the named problem and retire by hand, or queue it again.
6. If a deploy is cut off midway, the item is marked failed ("cut off") and nothing is retired. The new value is kept in
   Keychain (`rotor/pending/<job>/<secret>`) and under `~/.local/state/rotor/pending/` (0600, removed once verified), and
   the log says so. Never print those.

For one automatic secret in a hurry, `rotor rotate <id> --go` (background) still works and does the same checks in one run.

## Rules

- Never print, echo or paste a secret value. Fingerprints (first 8 hex characters) are fine.
- Never drive Chrome to a provider's key page, and never type a password or key into a page. Click steps are the user's;
  rotor takes the value they paste into the app (or the downloaded file). Never run `rotor inbox submit` with a value
  yourself, and never pass a value as an argument.
- Never open a provider page or the Rotor app for the user, and don't send notifications about a queued job: the app shows it.
- Entries with `confirm:` change something other people depend on (e.g. a partner's key). Get the user's go-ahead,
  then pass `--confirmed`.
- Don't delete AWS keys, Railway services or provider accounts without the user saying so. rotor only switches old AWS
  keys off; deleting is a separate step after a quiet week.
- rotor stops before changing anything if it can't read every host and Railway service. Rerun; don't work around it.
- File backups go to `~/.local/state/rotor/backups` (this machine) and `~/.rotor-backups` on each host (root's home
  with sudo), never beside the file; `rotor prune-backups` cleans them.
- The registry holds no values but maps the user's infrastructure: keep it private, never in a public repo. Never commit anything from `~/.cache/rotor`
  or `~/.local/state/rotor` (jobs live in `~/.local/state/rotor/jobs/`; they hold stages and messages, never values).

## The registry (`~/.config/rotor/registry.yaml`; see `registry.example.yaml`)

Each entry is keyed by an id:

| Field | Meaning |
|---|---|
| `provider` | `random` (the app's own secret), `aws_access_key`, `aws_ses_smtp`, `twilio`, `clerk`, `clerk_webhook`, `handoff` |
| `source` | Where the current value is read: one place, or `{field: place}` for pairs (AWS `id`/`secret`) |
| `also` | Write-only places (GitHub secrets, Keychain) that can't be found by scanning |
| `check` | Liveness check name from `rotor/checks.py` |
| `config` | Provider settings; any key ending `_from` names a place to read the setting from |
| `url`, `steps`, `retire`, `prefix`, `file_glob`, `title` | Handoff only: the page, what to click, how to retire, the value's prefix, a download to wait for, and the task's heading in the app (default `<id>: create a new key`) |
| `previous` | `{var, until_var, hours}`: keep the old value valid alongside (signup tokens). Written before the new value; rotor never deletes it, so remove it by hand after `until` |
| `account` | Handoff only: the provider's account id the new key must belong to, for when the old key is dead and can't say |
| `pattern` | Handoff only: regex the whole copied value must match (default: 12+ of `A-Za-z0-9_.+/=:@-`). With no `check`, `prefix` or `pattern`, rotor asks you to confirm the value's fingerprint |
| `health` | URLs that must return 200 after the rotation; or `{url, header, format}` to prove the new value is accepted and the old one refused |
| `leaked`, `confirm`, `notes`, `upgrade` | Audit flag; a precondition needing the user; notes shown in plans; how to make a handoff automatic |

Places: `railway:<project>/<service>/<env>:<VAR>`, `local:<path>:<KEY>`, `<host>:<path>:<KEY>` for each host in
`config.yaml` (env files or JSON files with dotted keys), `github:<owner>/<repo>:<NAME>`, `keychain:<service>`, `mcp:<server>:<VAR>`.

Railway variables that reference another service (`${{api.X}}`) are left alone and follow their source. Containers
to restart are found by asking `docker compose config` on the host which services run with the old value; only
running services with a restart policy are recreated (one-shot jobs pick the new value up on their next run).

## Adding a secret or a provider

- New secret: add an entry to `registry.yaml`, run `rotor where <id>`, then rotate.
- New check: add a function to `rotor/checks.py` and prove it returns True for a live key and False for junk.
- New API provider: subclass `Provider` in `rotor/providers.py` (`create`, `retire`), add it to `PROVIDERS`, and
  switch the handoff entries to it. Test it on a real rotation before trusting it.

## Making more of it automatic

These handoffs can become automatic once the user creates an admin credential and it's stored in Keychain as
`rotor/<name>` (the provider classes still need writing and testing when that happens):

| Keychain name | Unlocks |
|---|---|
| `rotor/openrouter-provisioning` | All OpenRouter keys |
| `rotor/openai-admin` | OpenAI project service-account keys |
| `rotor/elevenlabs-admin` | ElevenLabs service-account keys |
| `rotor/resend-admin` | Resend keys |
| `rotor/discord-bot` | Discord webhooks (bot needs Manage Webhooks) |
| `rotor/cloudflare` | Turnstile secrets |
| Clerk CLI logged in to the account that owns the app | Clerk secret keys (`provider: clerk`) |

Never automatable (no API anywhere): Stripe secret keys, GitHub App keys, Google OAuth client secrets. Keep those as
handoffs.
