---
name: key-rotation
description: Rotate API keys, tokens, passwords and signing secrets everywhere they're used, with the rotor CLI. Use when the user says rotate/roll/replace a key or secret, a key leaked or a provider was breached, asks where a secret is used, wants a secrets audit, or an app starts failing auth (401/403) and its key may be dead. Covers Railway, remote hosts over ssh (env and JSON files, docker compose services, containers), this machine's .env files, GitHub Actions secrets, macOS Keychain and Claude MCP config.
---

# Key rotation with rotor

`rotor` (on the PATH; settings in `~/.config/rotor/config.yaml`, secrets described in `~/.config/rotor/registry.yaml`) finds every copy of a secret by fingerprint, creates the new value
(through the provider's API, or a one-click handoff where no API exists), writes it everywhere, redeploys or restarts
what uses it, checks the running software picked it up, and retires the old value. It never prints values.
Some providers (OpenAI so far) are automatic after a **one-time setup**: the user supplies an admin key once.

Rotation is asynchronous. Claude never waits on the user's clicks: it **queues** a job, the user supplies the
click-through keys whenever they are free (the RotorBar menu bar app, or `rotor inbox`), and **`rotor tick`** deploys what is ready.
`rotor rotate --go` is only for automatic providers (or `--interactive`, when the user is at the keyboard).

## Commands

| Command | What it does |
|---|---|
| `rotor audit` | What needs doing: keys the provider now refuses (broken apps), leaked keys still live, keys over 90 days old, unregistered secrets. Start here. |
| `rotor check [id...]` | Does each registered secret's current value still work? About 30 s for everything. |
| `rotor where <id>` | Every copy of that secret and what rotating it would touch. Same as a dry run. Stops if a host or Railway service couldn't be read (`--partial` shows what was found anyway). |
| `rotor queue <id> [<id> ...]` or `rotor queue --leaked` | Plan everything once and create a **job**. Click-through (`handoff`) keys wait for the user in the inbox; automatic ones are ready; ones whose provider needs an admin key that isn't stored yet wait on one shared setup task. Unknown, already-queued and `confirm:` entries are skipped with a reason. Never opens a page, creates a value or deploys. Takes `--confirmed`, `--accept-suspects`, `--accept-unverified-account`, `--reason`. |
| `rotor inbox [--json]` | What needs the user: each job with its status and one-line summary, and the tasks (give a new key, delete an old key, a one-time setup). `--json` is the contract the RotorBar app reads. |
| `rotor setup --list` | Which admin credentials (one-time setups) are stored in Keychain, by name. Safe to run. |
| `rotor setup <name>` | **The user's command, not Claude's.** Reads an admin credential from stdin (typed unseen at a terminal), checks it with a read-only call, stores it in Keychain as `rotor/admin/<name>`, prints `ok` or `failed`. Names: `openai-admin`. |
| `rotor inbox submit <task>` / `done <task>` / `skip <task>` / `apply <job>` | What the app does for the user, one `{"ok", "message"}` line each. `submit` reads the new key from **stdin** (never an argument), or takes `--latest-download` for a key file. `done` confirms the old key is gone. `apply` deploys what is ready without waiting for the rest. |
| `rotor tick` | One pass: deploy every job that has ready keys and nothing outstanding (or that `apply` was pressed on), notice old keys that are now refused, prune jobs finished 30+ days ago. Exits quietly if a rotation or tick is already running. |
| `rotor rotate <id> [<id> ...] --go` | Rotate automatic-provider secrets in one run: one scan, one deploy per service, old values retired last. Without `--go` it's a dry run. Refuses `handoff` entries ("go through `rotor queue`") unless `--interactive`, which opens their pages and watches the clipboard. |
| `rotor rotate --leaked --go` | Every registry entry marked `leaked: true`, in registry order. `confirm:` entries are listed as skipped unless `--confirmed`. |
| `rotor sitting --plan [--audit FILE]` | The order a guided sitting would take the last audit's leaked keys in, what is already done, what needs a decision, and what nobody has placed yet. Touches nothing. The order comes from `sitting:` in `config.yaml`. |
| `rotor sitting` | **The user's command, not Claude's.** Goes through that order in the user's own terminal: hidden prompt for each new key, deploy, the app's check, a look for leftover copies of the leaked value, delete the old key, check again. If the old value has been put back, it starts that key again instead of asking for the old one to be deleted. A key is done only when the leaked value is dead. Stops at the first failure; run again to carry on, unfinished keys first. |
| `rotor propose [--audit FILE]` | Draft registry entries for the unregistered Railway secrets in the last audit, from names only. Prints YAML and saves nothing. |
| `rotor list` | Registered secrets; automatic, click, or setup (automatic once its admin key is supplied); last rotated. |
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
   **Setup tasks.** If the queue output says "one-time setup: N keys wait for the OpenAI admin key", the inbox has one
   task of kind `setup` (id `setup/openai-admin`) shared by all of them. Tell the user in one line ("the Rotor app is
   asking for an OpenAI admin key, once; after that these rotate by themselves") and stop. The task gives them the page
   (platform.openai.com/settings/organization/admin-keys) and a paste box; `rotor setup openai-admin` in their own
   terminal does the same. Once it is supplied, those keys are ordinary automatic ones and the next tick deploys them.
4. Deploying happens in `rotor tick`: it starts by itself when the last waiting key is supplied, when the user presses
   "Deploy now" (`inbox apply`), and every time the app runs a tick. Automatic providers only create their new
   value then, so Clerk's grace clock starts when the deploy does. To start it yourself run `rotor tick` with
   `run_in_background: true` (Railway's Hobby build queue can hold a deploy for 15 minutes; don't poll, wait for the
   notification), then read `rotor inbox`; the tick's own output is in `~/.local/state/rotor/tick.log`.
5. After the deploy each key ends in one stage: **done** (verified, old value retired), **retire** (a click-through key,
   deployed and verified: the user deletes the old key on the provider's page, and a tick marks it done once the provider
   refuses it; an OpenAI key lands here too when rotor wouldn't delete the old key itself, and the task's message says
   why, e.g. two keys look like it), **kept** (deployed but a problem stands, the message says which; the old value is left working), **skipped**
   or **failed** (the old key is untouched). Report the summary line from `rotor inbox` and any message on a kept or
   failed key. For a kept key fix the named problem and retire by hand, or queue it again.
6. If a deploy is cut off midway, the item is marked failed ("cut off") and nothing is retired. The new value is kept in
   Keychain (`rotor/pending/<job>/<secret>`) and under `~/.local/state/rotor/pending/` (0600, removed once verified), and
   the log says so. Never print those.

**Many leaked keys at once.** When the user wants to go through them, refresh the audit (`bin/audit-job.sh`), run
`rotor sitting --plan`, and agree the order and the app checks with them in `config.yaml` (`sitting:`, see
`config.example.yaml`). Put a key that isn't theirs alone to change under `needs_decision:`. Then they run
`rotor sitting` in their own terminal. If it stops, read the reason with them, fix the app, and have them run it again.
Progress is in `~/.local/state/rotor/sitting.json`; remove an entry there only if that key has leaked again.

For one automatic secret in a hurry, `rotor rotate <id> --go` (background) still works and does the same checks in one run.

## Rules

- Never print, echo or paste a secret value. Fingerprints (first 8 hex characters) are fine.
- Never drive Chrome to a provider's key page, and never type a password or key into a page. Click steps are the user's;
  rotor takes the value they paste into the app (or the downloaded file). Never run `rotor inbox submit` with a value
  yourself, and never pass a value as an argument.
- Admin keys are the user's alone. Claude never sees, types or pastes one: never run `rotor setup <name>` with input,
  never `rotor inbox submit setup/...`, never read `rotor/admin/*` from Keychain, and never ask the user to paste an
  admin key into the chat. Queue the job; the user supplies the key in the Rotor app or their own terminal.
- Never run `rotor sitting` without `--plan`, and never feed its prompts: every answer in it is the user's.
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
| `provider` | `random` (the app's own secret), `aws_access_key`, `aws_ses_smtp`, `twilio`, `clerk`, `clerk_webhook`, `openai` (automatic after the one-time `openai-admin` setup), `handoff` |
| `source` | Where the current value is read: one place, or `{field: place}` for pairs (AWS `id`/`secret`) |
| `also` | Write-only places (GitHub secrets, Keychain) that can't be found by scanning |
| `check` | Liveness check name from `rotor/checks.py` |
| `config` | Provider settings; any key ending `_from` names a place to read the setting from. `openai`: `project` (an OpenAI project id), only needed when rotor can't find the old key's project by itself |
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

## One-time setups (admin credentials)

A provider whose keys are only made through an admin API gets a named admin credential in `rotor/admin.py`
(`CREDENTIALS`) and a provider class with `admin = "<name>"`. The credential lives only in Keychain
(`rotor/admin/<name>`); rotor asks for it with one `setup` task and uses it only against its own API.

| Name | State | Unlocks |
|---|---|---|
| `openai-admin` | built (`provider: openai`) | OpenAI project keys: a new service-account key per rotation, the old key deleted |
| `openrouter-provisioning` | not built | All OpenRouter keys |
| `elevenlabs-admin` | not built | ElevenLabs service-account keys |
| `resend-admin` | not built | Resend keys |
| `discord-bot` | not built | Discord webhooks (bot needs Manage Webhooks) |
| `cloudflare` | not built | Turnstile secrets |

Clerk secret keys are automatic already (`provider: clerk`) once the Clerk CLI is logged in to the account that owns
the app.

How `provider: openai` decides, so its messages make sense:
- The project is `config.project`, else the one project whose key list shows the old key (OpenAI shows keys only as
  their start and last characters). No match, or more than one, and it stops before creating anything; set
  `config.project`. A pinned project that isn't where the old key really is gets refused.
- The new key must be listed in that same project, or it is deleted again and nothing is written.
- Retiring: a key rotor made earlier is retired by deleting its service account; any other key is deleted only if
  exactly one listed key matches it. Otherwise nothing is deleted and the user gets a retire task with the reason.

Never automatable (no API anywhere): Stripe secret keys, GitHub App keys, Google OAuth client secrets. Keep those as
handoffs.
