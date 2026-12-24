# Opal

A Nostr suite for [Omarchy](https://omarchy.org), in your bar. One small
daemon, one gem icon, and modules you switch on as you need them:

| Module | What it does |
|---|---|
| **Signer** | A NIP-46 remote signer ("bunker"). Your nsec stays in the system keyring, encrypted with your passphrase. Web and desktop apps log in with a `bunker://` link or a `nostrconnect://` QR/link, and you decide what each one may do. Inspired by [Amber](https://github.com/greenart7c3/Amber). |
| **Notifications** | Replies, mentions, reposts, reactions, zaps and NIP-17 DMs in an Inbox and as desktop popups, from your NIP-65 relays, honoring your NIP-51 mute list (private entries too). Hover a notification to mute its author: they're added to your mute list as a private entry, with a few seconds to undo, and Settings lists your mutes with Unmute. Inspired by [Omastr](https://github.com/barrydeen/omastr). |
| **Status** | NIP-38 statuses: what you're playing in any MPRIS player, a status you set, and automatic ones (calendar, away, focus). Optional scrobbles as kind 1073 ([draft NIP](docs/nip-scrobble.md)). Grew out of [noscrobble](https://github.com/derekross/noscrobble). |

## Features

### Profiles
- Several keys, plus **read-only profiles**: watch anyone's notifications with an npub or a NIP-05 address (`you@example.com`), no key needed.
- Import an nsec, hex key, `ncryptsec` (NIP-49) or recovery phrase (NIP-06), or create a new key.
- Copy your npub or an encrypted backup (`ncryptsec`) from the panel.
- Or sign through an **external signer** (e.g. Amber on your phone) by pasting its `bunker://` link.

### Signer (NIP-46)
- `bunker://` links (single-use, expire after an hour unused, QR code in the panel) and `nostrconnect://` links (click one anywhere; Opal asks you first).
- Every NIP-46 method: `connect`, `get_public_key`, `sign_event`, NIP-04/NIP-44 encrypt and decrypt, `ping`, `switch_relays`, `logout`.
- Each app gets its own key, so apps don't learn your npub until they ask, and one app's relay can't link your other apps.
- Per-app policy: **Basic** (everyday actions like notes, reactions and reposts are signed automatically), **Ask** for everything, or **Trust**.
- An approval dialog shows exactly what will be signed (content, key tags, odd dates), with "remember" choices from once to always.
- Profile, follow-list, relay-list and mute-list updates, deletions, private messages (NIP-17 direct and file messages, their seals and your DM relay list), relay logins (NIP-42 AUTH, which let an app read what a relay keeps for you alone, like DMs on an inbox relay), HTTP/Blossom auth tokens and wallet events always ask, under every policy but Trust. An approval is remembered for an hour at most, unless you confirm a longer one (a day, a week, always) with your Opal passphrase in the request dialog; it then covers that one kind for that one app, shows under the app's saved answers and can be forgotten there. Anything dated more than 10 minutes from now asks every time, whatever was remembered.
- Revoking an app takes effect at once: requests it still has waiting (for an unlock or for your answer) are refused and get no reply, and their prompts close. Pairing a local app again does the same to requests from its earlier pairing, and a stricter policy set while a request waits is the one that decides.
- Activity log of what each app did and why it was allowed or denied (saved rule, basic policy, you…), with a privacy mode.
- Kill switch to stop answering every app at once, remote and local; requests already waiting are refused too.
- **Local apps** (programs on this computer, like [Peridot](https://github.com/derekross/peridot)) can use your key too, but only after you pair them in the same dialog, which shows which program is asking. They appear under Apps with the same policies, saved answers and activity log, and can be revoked there. Blossom and relay-auth kinds still ask every time. See [Local apps](#local-apps).

### Notifications
- Inbox with filters (all, replies, zaps, DMs), unread dot on the gem, context of the note being replied to or reacted to.
- Desktop popups with avatars; clicking opens the note in your client of choice (Primal, Jumble, Coracle, noStrudel, Ditto, Nostrich, njump), in your **default app** for Nostr links, or in any other client by setting `notifications.client` to its https URL (with an optional `{nevent}` placeholder).
- **Default app** opens notifications as `nostr:` / `web+nostr:` links in the app installed for them: native Nostr apps register `nostr:`, installed web apps like Ditto, Coracle and noStrudel register `web+nostr:`. Settings lists those apps; picking one makes it the desktop's default for Nostr links, so other programs use it too. Opal uses your pick, then the default for `nostr:`, then for `web+nostr:`, and opens njump when no app handles Nostr links.
- Zaps are checked (the zap request must be signed and addressed to you, and the amount must match the invoice) before they're shown.
- DMs are decrypted with your key while Opal is unlocked; ones that arrive while locked wait until you unlock. Message text stays out of popups and storage unless you turn previews on.
- **Spam filter** (Settings, on by default). Notifications from people you don't follow are set aside when several people you follow muted or reported the author, when the author repeats the same text or stuffs hashtags, or when [nspam](https://github.com/derekross/nevermore/tree/main/crates/nm-trust/nspam), a spam model that runs on your computer, scores their recent notes as spam. Filtered ones don't pop up or count as unread; they stay in the Inbox under **Filtered**, each with its reason and a "Not spam" button that exempts the author for good. **Only from my network** also filters everyone except the people you follow and the people they follow, zaps and DMs included. To do this Opal reads your follow list, your follows' follow lists, public mutes and reports (twice a day), and a stranger's last 10 notes, from your own and the bootstrap relays, which can see those requests; a stranger's popup waits up to 8 seconds for the answer. With the filter off, nothing is judged or looked up. The rules are [Nevermore](https://github.com/derekross/nevermore)'s; the nspam model is by Barry Deen (MIT).

### Status (NIP-38)
- Now playing from Spotify, browsers, mpv or any MPRIS player, with a link to the song, cleared when you pause. Choose which players to ignore.
- Set a status with an optional link and an expiry (1h, 4h, today, until cleared).
- Automatic statuses you can switch on: "In a meeting" during khal events, "Away" while the screen is locked, "Focusing" during Do Not Disturb.
- A local listening history with top artists; optionally published as kind 1073 scrobbles.

## Security

Opal holds your nsec, so it's built to be careful:

- **Encrypted at rest.** Your account keys go into the Secret Service (gnome-keyring) *only* as NIP-49 `ncryptsec` (scrypt, N=2^18). Omarchy's keyring has no password of its own, so your Opal passphrase is what protects the key. New passphrases must pass a strength check. The signer's own keys can't be wrapped that way, because it answers apps while Opal is locked: each connected app's NIP-46 transport key and Opal's client key for an external signer are kept in the keyring as plain keys. They can't sign as you, but a copy of your keyring is enough to pose as your signer to an app you already connected; disconnecting the app retires its key. Opal keeps only a SHA-256 hash of a paired local app's token; the app keeps the token itself (Peridot keeps it in the keyring, next to its own keys), and it only works from the systemd unit or program that paired.
- **In memory only while unlocked.** Keys are wiped when Opal locks: after a timeout you choose, when the screen locks, and before suspend. Only your own approvals count as activity; apps can't keep it unlocked.
- **No leaks from the process.** Core dumps are off and other processes of your user can't read the daemon's memory.
- **Local control socket** (`$XDG_RUNTIME_DIR/opal.sock`) is `0600` and the daemon checks the caller's user id, but any program running as you can reach it, so reaching it grants nothing by itself. Anything that grants authority or shows content (answering a request, accepting an app, editing apps and rules, accounts, settings, reading requests, activity or messages) needs the **UI session token**, which the daemon hands out only when the passphrase is verified: the panel gets it when you unlock (or sign in after the shell restarted) and keeps it in memory only; the `opal` command asks for the passphrase when it needs it. Without the token a connection gets the bar's counts and nothing else, and the event stream is redacted the same way. Programs on this computer sign only through a pairing you approved (see [Local apps](#local-apps)), and changes that weaken protection (full trust for an app, permanent allow rules, remembering an approval of a sensitive kind for longer than an hour (in the request dialog or in an app's rules), turning auto-lock off, deleting a key) need the passphrase again. Wrong passphrases back off. What this can't stop: a program running as you that reads the panel's memory or logs your keystrokes; on Omarchy, Yama's ptrace scope keeps the former to a process's own children.
- **Private mutes are cached in the keyring.** Most clients keep a mute list's entries encrypted, so notifications can only honor them once Opal has decrypted them with your key. To keep them working after a restart while Opal is locked, the decrypted list is kept as one keyring item (`kind=mute-cache`). Omarchy's keyring has no password of its own, so treat that copy as readable by anything running as you. It is replaced when your list changes, deleted with the account, and cleared by `uninstall.sh --purge`.
- **Relay AUTH (NIP-42).** Some relays only hand your DMs to you, or only take your lists from you (Haven's inbox and outbox, for example). While Opal is unlocked it answers their AUTH challenge with your key, for the relays it reads notifications and DMs from and the ones it updates your mute list on. That tells those relays the connection is you. It signs nothing else this way; AUTH for apps goes through the signer's rules as before.
- **Nothing private on a command line.** Any user on the computer can read a process's arguments in `/proc`, so the panel copies to the clipboard through `wl-copy`'s stdin (a `bunker://` link carries its connection secret, a key backup is your encrypted key), and opald sends desktop notifications straight over D-Bus rather than through a helper's arguments (a popup can hold a DM's text).
- **Remote apps get nothing without a connection**, and only what their policy or you allow once connected. Strangers get no reply at all.
- **Untrusted text is only ever shown as plain text** in the panel and in popups.
- **The shell never loads a picture someone else chose.** Profile pictures (https only) and album art go through opald: it downloads at most 1 MiB within a few seconds, a separate short-lived `opald thumbnail` process (limited in memory and CPU, holding none of your keys) decodes it, refusing anything over 8192 pixels a side or 128 MiB decoded, and writes a 256-pixel PNG to `~/.cache/opal/thumbs`. The panel and the notification popups only load those PNGs.
- **Text fields don't read the clipboard on their own.** Qt's text fields read whatever another program offers every time the clipboard changes; Opal's stay read-only to Qt and handle typing themselves, and a paste reads at most 16 KiB within 2 seconds in a separate process.
- **Hardened systemd unit**: no capabilities, seccomp filter, read-only home except Opal's own directories.
- **The installer only touches what it can prove it wrote.** Every file `install.sh` writes is recorded with its SHA-256 in `~/.local/state/opal/installed.tsv`, and `dist/known-hashes.tsv` lists every file each Opal version has installed. A path is replaced or removed only while it is a regular file (never a link or a folder) whose hash matches one of those, and every replacement checks the bytes it swapped out, after the swap, so an edit made in between is kept. Everything else (a file you edited, one you added, a link, a folder, another program's `opal`, a masked unit) stays and is named in the output; where going on isn't safe (a binary or unit that isn't Opal's) the install stops before writing anything. Binaries from before Opal kept records are replaced only with your consent and a backup Opal never deletes. Changing the default `nostrconnect://` handler asks first. `tests/install/` exercises all of this against a sandboxed home on every release.

## Requirements

- Omarchy (the Quattro shell with plugins) on Arch
- Optional: Rust, to build the daemon yourself (`sudo pacman -S --needed rustup && rustup default stable`). Without it, the installer downloads release binaries (x86_64 and aarch64).
- A Secret Service provider: gnome-keyring (Omarchy's default)
- Already on Omarchy: `systemd` (user services), `curl`, `jq`, `xdg-utils`
- Optional: `khal` for the calendar status

## Install

Opal is a small daemon plus an Omarchy shell plugin. `omarchy plugin add`
only copies plugin files (it never builds anything), so the daemon is
installed with the included script.

**With the Omarchy plugin command**

```sh
omarchy plugin add https://github.com/derekross/opal.git --enable
~/.config/omarchy/plugins/derekross.opal/dist/install.sh
```

**Or from a clone**

```sh
git clone https://github.com/derekross/opal.git
cd opal && ./dist/install.sh
```

Either way, `install.sh` puts `opald` and `opal` in `~/.local/bin`,
enables the `opal.service` systemd user service, registers the
`nostrconnect://` link handler (asking first if another app has it), and puts
the Opal gem in the bar. Click it to add a key or watch someone.

It records what it writes in `~/.local/state/opal/installed.tsv` (path and
SHA-256), checks every path before it changes anything, and prints what it
keeps. If `~/.local/bin/opald` or `opal` already exists without a record (an
Opal 0.2 or 0.3 you built from source, or something else), it asks before
replacing it; for a non-interactive run pass `--replace-existing=<path>` for
each. The old file is moved to `~/.local/state/opal/backup/` and never deleted.

**Binaries.** With Rust installed, `install.sh` builds from source. Without it,
it downloads the release matching the plugin's version from
[GitHub Releases](https://github.com/derekross/opal/releases). Each release is
built by GitHub Actions from its tag. The installer accepts the download only
if it matches the hash pinned in the checkout itself
(`dist/release-checksums.tsv`, added after each release once its build
attestation was verified, with the source commit the attestation names), so
the bytes you run are tied to a reviewed commit rather than to whatever the
release page holds today; when the GitHub CLI is signed in it verifies the
attestation again. The pin includes the tarball's size, and the download is
bounded to it (and to sane connect, total and stall limits), so a stalled or
oversized response can't hang the install or fill the cache. A checkout
without a pin for its version refuses the download and says so. Choose explicitly with `install.sh --build` or
`install.sh --prebuilt`. To check a download yourself:
`gh attestation verify opal-v0.3.2-x86_64-linux.tar.gz --repo derekross/opal`.

### When the keyring is locked

Opal keeps its items in the Secret Service's *default* collection. On most
systems that's the login keyring, which is unlocked when you log in. If yours
points somewhere else (a separate `Default keyring`, say), it is still locked
when Opal starts. Opal then asks the keyring to unlock (its own password
prompt) and waits, and the bar says it's waiting for your keyring. If you
dismissed the prompt, **Unlock keyring** in the panel shows it again; unlocking
it any other way (Seahorse, say) works too. Opal starts as soon as it's
unlocked.

## Update

```sh
omarchy plugin update derekross.opal
~/.config/omarchy/plugins/derekross.opal/dist/install.sh
```

(From a clone: `git pull && ./dist/install.sh`.) Updating keeps your keys and
settings. The unit, launcher and plugin files from any earlier Opal version
are recognised by their release hashes and replaced; a file you edited stays,
the output says so, and Opal's version of it isn't installed. The service is
enabled on first install only; an update restarts it if it is running Opal's
binary, and never re-enables one you disabled.

## Remove

```sh
~/.config/omarchy/plugins/derekross.opal/dist/uninstall.sh      # or ./dist/uninstall.sh in a clone
omarchy plugin remove derekross.opal                             # if added with omarchy plugin add
```

This stops and removes the service, binaries, link handler and plugin, but
only what it can verify Opal wrote: a unit, launcher or plugin file you edited
stays (a changed unit is stopped, not disabled, and the script tells you what
to do), a masked or linked unit and a unit provided from elsewhere are left
alone, folders keep anything you added, and only Opal's own entry is taken out
of `mimeapps.list`. Your keys stay in the keyring (encrypted) along with
Opal's settings and history, so reinstalling picks up where you left off. To
delete those too, export a backup of your keys first, then run
`uninstall.sh --purge`: it removes `$XDG_DATA_HOME/opal`, `$XDG_CONFIG_HOME/opal`
and `$XDG_CACHE_HOME/opal`, clears Opal's own keyring items and reports how
many were actually cleared. Backups in `~/.local/state/opal/backup/` are never
deleted, not even by `--purge`.

## Use

Everything is in the panel. From a terminal:

```sh
opal status                          # lock state, profiles, modules
opal unlock / opal lock
opal account add [--generate]        # import (asks for the key) or create
opal bunker --qr                     # single-use bunker:// login for an app
opal connect 'nostrconnect://…'      # hand a link to the panel for approval
opal prompts / opal approve <id> --remember 1h / opal deny <id>
opal apps / opal rename <id> <name> / opal revoke <id> / opal log
opal inbox [--read | --filtered]     # notifications, or what the spam filter set aside
opal watch derekross@grownostr.org   # read-only profile
opal set-status "At Nostrville" --for 4h / opal clear-status
opal plays                           # now playing and recent listens
opal module notifications on         # turn modules on or off
```

Bind a key to the panel, e.g. in `~/.config/hypr/hyprland.lua`:
`omarchy-shell opal panel` (also `opal notifications`, `opal lock`, `opal approvals`).

## Local apps

A program on this computer can use your key over the control socket, the way
[Peridot](https://github.com/derekross/peridot) does to sign its synced
settings. It never sees the key: it pairs once, then sends a pairing token
with every request, and each request goes through the same policy, saved
answers and prompts as a NIP-46 app.

**Pairing.** The program calls `app.connect` with its id, a display name,
the event kinds it will ask for, whether it needs NIP-44 encryption of its
own data, and whether it will send private messages (NIP-17), which means
encrypting to other people's keys. The approval dialog shows all of that
plus where the program runs (its systemd unit, e.g. `peridot.service`, and
its executable path when that can be read) and the account it would sign
as. You pick a policy and tick what it may always do; sensitive kinds
(Blossom and HTTP auth, relay logins, deletions, the seal of a private
message…) and decryption can't be pre-allowed, so they ask each time.
An approval of a sensitive kind is remembered for an hour at most, unless
you confirm a longer one with your passphrase when it asks, or give the
app full trust (which needs your passphrase too). Pairing again replaces the earlier pairing: new
token, fresh rules.

**Afterwards.** The app is listed under Apps with where it paired from;
change its policy, delete saved answers or revoke it there. Revoking stops
its token at once. The token only works from where the pairing was made:
the same systemd unit, and the same executable where Opal could read it. A
daemon running from a different unit (or a development build run from a
terminal) is told to pair again, and you get a prompt. While Opal is locked,
local apps are refused straight away rather than kept waiting, and nothing
is logged.

Why the unit and not just the path: the daemon runs in a hardened user
service, and from inside one Linux won't let it read `/proc/<pid>/exe` of
another sandboxed, non-dumpable service (that needs ptrace rights over the
peer). The cgroup, and so the unit name, is set by systemd and readable by
anyone.

**What it can't do.** Any program running as your user can open the socket,
so the socket itself grants nothing: it takes a pairing you clicked through,
and then only the declared kinds, under the rules you set. Answering prompts,
accepting apps and everything else the panel does need the UI session token
(see [Security](#security)), so a program can't pair itself or approve its own
requests. A program that is already running as you could copy the paired
app's token and start the real program, so the unit check is a second lock,
not a wall; what protects the key is the prompt, the rules and the activity
log.

The methods, over `$XDG_RUNTIME_DIR/opal.sock` (newline-delimited JSON, see
`crates/opal-core/src/ipc.rs`):

```jsonc
{"id":1,"method":"app.connect","params":{"app":"peridot","name":"Peridot","kinds":[30078,22242,24242],"nip44":true,"dm":false,"pubkey":"<hex, optional>"}}
// blocks until you answer (5 minutes at most) → {"token":"<64 hex>","pubkey":"<hex>"}
// or an error: "declined", "timed out", "that app is already waiting for your approval"
{"id":2,"method":"app.sign","params":{"token":"…","event":{"pubkey":"…","created_at":1727300000,"kind":30078,"tags":[],"content":"…"}}}
// → the signed event
{"id":3,"method":"app.nip44","params":{"token":"…","op":"encrypt","content":"…"}}   // op: encrypt | decrypt, to the app's own account
// → {"content":"…"}
{"id":3,"method":"app.nip44","params":{"token":"…","op":"encrypt","content":"…","pubkey":"<recipient hex>"}}   // to another key: needs "dm", encrypt only
{"id":4,"method":"app.status","params":{"token":"…"}}
// → {"pubkey":"…","name":"Peridot","policy":"basic"}
```

Errors apps should expect: `not paired` (unknown or revoked token: pair
again), `paired with a different program (<path>); pair again`, `Opal is
locked`, `<name> didn't declare kind <n> when it paired`, `<name> didn't ask
to send private messages when it paired`, `local apps only decrypt their own
data`, `user rejected`,
`denied by a saved rule`, `timed out waiting for approval` and
`too many pending requests`.

## Layout

```
crates/opal-core     config, key import, keyring store, vault, NIP-05, database
crates/opal-kit      shared runtime: signers, relays and outbox, control socket, QR
crates/opal-signer   NIP-46 signer (protocol, URIs, permissions, request loop)
crates/opal-notify   notifications (classification, relay engine, store, links)
crates/opal-status   statuses and scrobbles (MPRIS, music tracker, auto statuses)
crates/opald         the daemon: socket API, modules, locking, desktop popups
crates/opal-cli      the `opal` command
shell-plugin         Omarchy shell plugin (bar gem, panel, approval dialog)
dist                 systemd unit, link handler, install/uninstall scripts, known release hashes
.github/workflows    release builds (tag vX.Y.Z → GitHub Release)
docs/nip-scrobble.md draft NIP for kind 1073 scrobbles
tests/install        installer tests (sandboxed HOME, stubbed systemctl/omarchy)
tests/interop        nostr-tools BunkerSigner against the signer
tests/qml            headless tests for plugin QML (Qt's qmltestrunner)
```

## Development

```sh
cargo test                                             # unit + end-to-end tests
cargo test -p opal-core --test keyring -- --ignored    # real Secret Service
(cd tests/interop && npm install && npm test)          # nostr-tools interop
tests/install/run.sh                                   # install/uninstall against a sandboxed home
tests/qml/run.sh                                       # plugin QML, headless
./dist/dev-plugin.sh                                   # sync the shell plugin and reload it
```

To release, bump the version in `manifest.json` and `Cargo.toml`, run
`./dist/gen-known-hashes.sh > dist/known-hashes.tsv` (the installer's table of
every file each version installs), commit, then
`git tag vX.Y.Z && git push origin vX.Y.Z`. The workflow checks that all three
versions match and the table covers the tag, runs the tests, and publishes
the binaries. Then `./dist/pin-release.sh vX.Y.Z` (needs a signed-in GitHub
CLI): it downloads the tarballs, verifies their build attestations and that
they were built from the tag's commit, and pins their hashes in
`dist/release-checksums.tsv`; commit that, and the no-Rust install for that
version works from then on.

The plugin's service is `keepLoaded`, so changes to `OpalService.qml` need
`omarchy-restart-shell`. For experiments, run a separate daemon that can't
touch your keys: `opald --memory-keyring --socket /tmp/x.sock --db /tmp/x.db --config /tmp/x.toml`.

## License

MIT. Release tarballs carry `THIRD_PARTY_LICENSES.txt`, the licences and notices of
everything linked into the binaries (`dist/third-party-licenses.py` writes it).
