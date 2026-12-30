# Sliccy

![Sliccy, a felt ice-cream cone, pulls the launch lever of a rocket whose nose is a waffle cone](https://raw.githubusercontent.com/ai-ecoverse/sliccy-app/main/docs/hero.webp)

A native macOS 26 launcher for managing SLICC instances and their access, built
with SwiftUI and AppKit. The unified entitlement view prioritizes running agents, model assignments,
shared credential metadata and screen access. Transcripts and prompt composition
are not part of the launcher UI.

## Local build

Targets macOS 26 or newer on Apple silicon. Development builds are tested with
Xcode 27 / Swift 6.2 or newer. SwiftPM resolves Sparkle for app updates.

```sh
./script/local_build.sh --check  # macOS / selected Xcode prerequisites only
./script/local_build.sh          # fetch pinned CLIs, build; do not launch
open dist/Sliccy.app             # launch when ready
```

The local build rejects proof-build flags and leaves native capture disabled.
It requires network access to fetch the checksum-verified slicc and playwright-cli.
Both are bundled without replacing the system installations. Settings → Runtime
can select other executables and check compatibility. The build script stages and
ad-hoc signs `dist/Sliccy.app`; this is a development build, not notarized.
The push-to-main workflow publishes a Developer-ID-signed and notarized GitHub release when conventional commits call for a release;
see [build and signing](docs/BUILDING.md). Signing does not enable screen sharing.
`--build`, `--verify`, `--debug`, `--logs`, and `--telemetry` support development.
To try the UI without loading or changing saved sessions:

```sh
open -n dist/Sliccy.app --args --preview --show-overview
```

Screen controls are hidden by default. Add `--screen-demo` to that preview command
to show simulated controls; this does not enable native capture or request screen
permission. Capture-audit maintenance does not start while the release policy is disabled.

The bundled CLI is the existing integration baseline, not a claim of compatibility
with newer CLI releases. Updating it is separate from getting this local build running.

## Current behavior

- Normal launches show saved real connections, or an empty connection screen. Those
  that were linked when Sliccy stopped link again (see below); the rest start
  disconnected. New Session joins an existing SLICC instance using its join URL.
  Sample sessions and their simulated controls are available only with `--preview`.
  Old demo data is preserved separately and no longer appears in the normal workspace.
- Live agent/model and credential rows come from the connected runtime; missing
  data stays unavailable. Local sessions launch or reuse the SLICC Chrome profile through the bundled CLI, with browser and network access. Disconnecting preserves Chrome and its profile.
- One view contains inline switches for browser, network, shell, SFTP, credentials,
  folder sharing and write access. No tabs or edit dialog.
  The folder picker adds paths; switching access off retains the folder configuration.
- In the optional screen demo, scope can be full screen (all apps) or a selected window, both view-only.
  The two scopes are alternatives, each with an immediate off switch.
- New Session connects through `slicc - follow --json`.
  Live connections report lifecycle and effective resource grants. They offer no
  Mac folders, browser, network exit, shell or credential broker by default. They do not start
  transcript watching or fetch conversation history.
- Live credential controls use v1.56's process-local lease metadata. “Allow new
  credentials” explicitly enables the broker (reconnecting once), then controls
  future issuance. Each issued lease has an off switch to request revocation.
  Provider revocation and SLICC vault removal are reported separately.
- Live agent inventory uses `agents --json --watch` from CLI v1.57: running counts,
  opaque agent/parent IDs, status, queued requests, provider and model. Whole snapshots
  replace rows, including after agent restarts. Stale/disconnected data is labeled.
  SLICC must support inventory (bios#1240); unsupported instances show an unavailable
  message and Retry. No names are invented, and missing models stay unreported.
- Approvals use `approvals --json --watch` and `decide` (slicc-cli#801): seven's pending
  `user`-tier items for a live connection, with kind, agent, detail, the judge's verdict
  and time left. Allow once and Deny are always offered; Always only when the item allows
  it, Deny and stop only when it is stoppable. macOS notifications offer Allow once and
  Deny, never Always; Allow once needs an unlocked Mac. Their body is the item's detail
  (for example a sudo command), which macOS may show on the lock screen depending on
  notification preview settings. Guest message text is not shown. A stopped or reconnecting stream
  is labelled and can't be answered. Older CLIs or sevens show an update message.
- Each instance lists its browser's tabs. Click a tab to bring it to the front, swipe
  it (or hover and press ×) to close it, and drag it onto another instance in the sidebar
  to move it there; the context menu offers the same actions, including Move to.
  Demo instances simulate tabs, and dragging reorders them. Local sessions use their
  browser's own loopback CDP endpoint; remote ones start an explicit, Sliccy-owned
  `slicc - cdp` bridge (loopback only). Both use the bundled playwright-cli;
  moving a live tab uses `playwright-cli teleport` (2.17.0+, bundled), which carries its
  URL, cookies, localStorage and sessionStorage in memory, then closes the original.
  Live tabs keep the browser's order: CDP has no command to move a tab in the tab strip.
  Demo and live instances never exchange tabs.
  Tab icons come from each site's `/favicon.ico` or declared `<link rel=icon>`, fetched by
  the Mac without cookies or a disk cache, once per origin per launch.
- Complete vault inventories are not reported; lease metadata is not vault contents.
- Screen selection remains demo-only. No screen is captured or OS capture permission requested.
  Credential controls send metadata-only requests to the app-owned CLI; the app never reads tokens.
- Instance settings and sample grants persist locally. Join URLs pass to the CLI via
  stdin. A join URL is saved only after it links: in the login keychain (one item per
  session, service `ai.sliccy.mac.join-url`), so reconnecting after a relaunch needs no
  re-entry. Removing the session deletes it. Never in UserDefaults, argv or logs.
- Signed releases with iCloud enabled also sync linked join URLs through iCloud
  key-value storage (container `S8LB56P782.ai.sliccy.trays`), in the format of slicc's
  `RecentJoinStore`, shared with Sliccstart and the iOS follower. Each device writes
  only its own key, with its five newest join URLs for 30 days. New Session and
  Reconnect offer join URLs from other devices and Sliccstart's running tray sessions,
  showing names, devices and hosts but never the URL. A missing keychain item is
  restored from iCloud only for the same URL fingerprint. Settings → General can turn
  sync off. iCloud key-value storage is not end-to-end encrypted unless Advanced Data
  Protection is on. Builds without the entitlement never write join URLs to it.
- Signed releases with CloudKit enabled share tabs with Sliccy Browser on iPhone, iPad
  and Apple Vision Pro through its iCloud container (`iCloud.ai.sliccy.browser`, zone
  `SliccyTabs`). Only the tabs an instance's Browser tabs section lists are shared,
  with the full addresses the browser reports. Sliccy Browser's tabs appear in the
  sidebar, and a tab can be sent either way. A tab sent just before the iCloud account
  changes or the shared tabs are deleted may not arrive, so send it again. Settings →
  General → Tabs turns sharing off. See [tab sharing](docs/TAB-SYNC.md).
- Closing the window keeps the menu-bar app running. Quitting disconnects live
  links and leaves the browser open. Simulated screen sharing never resumes.
- Relaunching links again the sessions that were linked, linking or reconnecting
  when Sliccy last stopped, whether it quit, crashed or was replaced by hand. Sliccy
  keeps that list (session IDs and the PID and start time of each session's CLI
  processes, never a join URL) in its preferences, rewritten as links change and once
  more at quit. A session you disconnected, whose browser access you switched off, or
  whose link ended on its own is not on it. At launch those sessions show as
  connecting while the previous CLIs exit; a CLI a crash left running (same PID and
  start time, now orphaned) is asked to detach with SIGTERM, which keeps its browser
  open. A local session links again only if its browser is still open with its
  profile, so a relaunch never opens a browser you closed; a remote one with the join
  URL saved in the keychain. Credential offering is not resumed. A session that can't
  link again stays disconnected as “Couldn't reconnect”, with the reason, and Connect
  tries again; nothing asks for input at launch.
- Updating in place keeps local browser links, as the CLI's dashboard update (`u`)
  does, and also carries credential offering across. Right before Sparkle relaunches,
  Sliccy records the sessions that are linked or linking and whether each one offered
  credentials. It then detaches them with
  `--keep-browsers`, so Chrome and its SLICC tab stay open. The updated app reads the
  record once. Only a build other than the one that wrote the record uses it; an
  update that didn't install resumes like any relaunch, without credential offering.
  The app then shows those sessions as connecting, where Disconnect cancels, and waits up to 8 s for the old CLI processes
  to exit. Then it links the same sessions again with their saved access settings.
  If an old process is still running at the deadline, the session stays disconnected
  with a message rather than running a second CLI. A record older than 10 minutes
  is ignored. The record holds no join URL. Remote sessions resume with the join URL
  saved in the keychain; one that never linked asks for it again.

Native view-only components remain disabled. The bounded hosted capture trial is
closed with [explicit limitations](https://github.com/ai-ecoverse/sliccy-app/issues/11);
no end-to-end case passed. Capture probes and proof builds are not part of the local
UI build instructions.

See [access-management design and dependencies](docs/ACCESS-MANAGEMENT.md) for the
approved agent-inventory work and proposed credential/screen contracts. The
[CLI contract](docs/CLI-CONTRACT.md) records released transport capabilities and
the older internal prototype adapters, now removed from the user-facing flow.

### Browser leases

A local session can lend one tab of its browser to a job running elsewhere, limited
to the sites and actions you approve. Pair the job's link first with
`slicc lease pair --link <label> --peer <fingerprint>`. Then, in the session's **Browser leases** section, choose
**Open lease-only link…**, enter that link's label and the job's tray join URL, and
connect.

Each request shows the job's full holder fingerprint, the sites it asks for, what it
can do there (read, interact, run JavaScript, read storage) and for how long.
Approve or deny it; closing the review grants nothing. A job can ask to add sites to
a lease it holds, without extra time. Active leases are listed with their end time,
and **Revoke now** ends one at once. Revoking stops further access but does not undo
what the job already did. Older CLIs show **Browser leases unavailable**.

### Local browser controls

Local sessions report the CLI's live capabilities and network policy. Access changes
reconnect the owned CLI after its previous process exits, keeping the selected browser open.
Linking a session whose browser is still open in its profile (after Disconnect, an access
change, a quit or an update) attaches to that browser by its `slicc browsers --json` id,
instead of launching the profile again, which the CLI refuses while it is in use. The CLI
attaches to six's profile by itself.
Browser control off disconnects the whole local link. Network relay off denies
IPv4, IPv6 and the CLI's explicit LAN/loopback allow ranges, and disables its
kernel listener; it does not firewall Chrome or commands run through shell access.
Shell and SFTP are explicit opt-ins (SFTP also needs shell). Credential offering is
memory-only; turning it off does not revoke leases already issued.

“Show in [browser]” activates the unique SLICC app tab at the CLI-reported local
endpoint. It does not create a duplicate tab or navigate unrelated tabs. The welcome
screen defaults to the existing dedicated Chrome profile. Browser and profile menus
let you choose an installed Chrome, Edge, Brave or Chromium browser and an existing
SLICC profile, or name a new profile. These are separate from everyday browser
profiles. New sessions enable browser control and network, with shell and SFTP off.
The same choices are available in the new-session form.

### Releases and automatic updates

Download the latest signed [GitHub release](https://github.com/ai-ecoverse/sliccy-app/releases/latest), open the DMG, and drag Sliccy to Applications. The release supports Apple silicon and macOS 26 or newer. Sliccy 7.x is the successor to Sliccstart 6.x. The final Sliccstart installs Sliccy itself; older Sliccy test builds install the DMG once, and Sliccy 0.2.0 can update through Check for Updates.

Release builds use Sparkle 2.10.1 to check for updates automatically. Use **Sliccy → Check for Updates…** or **Settings → General** to check manually or disable automatic checks. Installation requires confirmation and restarts Sliccy; Chrome stays open, and local links need reconnecting. Update archives are Ed25519-signed in addition to Developer ID signing and notarization. Development/preview/proof builds do not start the updater.

Maintainers: push reviewed conventional commits to main. `fix:` produces a patch, `feat:` a minor, and `!` or a `BREAKING CHANGE:` footer a major release. Documentation, tests, and chores alone do not release. CI uses locked semantic-release tooling, full Git history and the last published tag; it generates release notes and updates `release/version.json` only in the runner checkout. The checked-in JSON remains the local-development baseline and Sparkle configuration, not a manual release switch. No version-bump commit is pushed back to main.

The Sparkle build number is one greater than the larger of the previous published appcast build and the development baseline. It is monotonic and separate from the semantic version. A missing/mismatched previous appcast stops the release. The workflow tests, builds, signs nested Sparkle components and the app, notarizes/staples, verifies the update signature against the bundled public key, then tags and publishes the DMG, updater ZIP, SHA256SUMS and appcast together. Assets are uploaded to a draft before it becomes public. Existing versions are never overwritten. A failed publication may leave a tag or draft: inspect it before recovery; do not automatically rerun or delete it.

Node 26.13+ (semantic-release 26's floor; CI's test and release jobs use it) and `npm ci --ignore-scripts && npm test` run the release-tool checks. `npm run release` is restricted to the upstream main-push CI context. The Sparkle private key stays in the GitHub `signing` environment; it is never committed. See [Sparkle's integration guide](https://sparkle-project.org/documentation/) for the update model.

The CLI is pinned and checksum/signature-verified by `script/fetch_cli.sh`. Renovate opens a `fix(deps)` PR for each new slicc-cli release that moves the release tag and both architecture hashes together (taken from the release's `SHA256SUMS`); CI downloads both pinned binaries and checks them against the hashes and the Developer ID requirement. Renovate merges the PR itself once every check and AI review on it is green, which cuts a patch release; it never merges a red or pending PR, and other dependency PRs still wait for review. At runtime, Sliccy does not independently download CLI updates: the bundled CLI updates with the signed app through Sparkle. Sliccy runs every CLI with `SLICC_NO_UPDATE_CHECK=1`, so neither the bundled CLI nor a custom one checks for updates or prints update notices. A custom executable selected in Settings → Runtime remains selected across app updates and is managed separately.

### Coming from Sliccstart

When Sliccstart's **Open Sliccy** starts Sliccy, Sliccy starts the session in SLICC six's Chrome profile, or links the one it already has. That opens `https://www.sliccy.ai/7/`, where SLICC moves six's profile into seven in place, with its tabs and sign-ins. Opening Sliccy from Sliccstart again links the same session; it never adds a second one. A Sliccy that is already running doesn't get Sliccstart's request, and launching Sliccy any other way doesn't start a session.

The first time, Sliccy also takes over Sliccstart's mount table: each folder becomes a shared folder of that session, read and write as in six, and named after the last part of its six path (`~/Projects/site:/mnt/site` is shared as `site`). In seven, mount a shared folder by its name. Folders that are switched off or no longer exist aren't shared, and while the session is linked the access view shows each folder as offered to SLICC, or why the CLI skipped it (a folder that holds keys, say). Sliccy reads Sliccstart's settings once and never changes them. Sliccstart's *Launch browser at startup* has no counterpart: Sliccy never links a session by itself when it opens.

After that handoff, Sliccy offers once to become the default browser, unless it already is. Links that still reach Sliccstart are passed on to Sliccy.

Local sessions share Mac folders from the Folders section of their access view. **Add Folder…** shares a folder read only; **Allow changes** lets SLICC change it. Folder changes reconnect the CLI, as other access changes do.

### Default web browser

In Settings → General, choose **Make Sliccy Default Browser…** and confirm with macOS. Sliccy handles HTTP/HTTPS links by opening new tabs in an attached local SLICC browser first. If none is attached, it starts the preferred browser session, or the first configured local profile, with that session's saved browser and access settings. The preference also breaks ties between attached browsers. No configured profile means setup is required; Sliccy never silently creates a Chrome profile for incoming links.

The setting is optional. Incoming links are queued only in memory while the browser connects; failures are shown rather than forwarded recursively through the OS default browser. Remote sessions are never destinations. Local files sent to Sliccy open in the same browser profile, regardless of file type or which app sent them. This includes sign-in forms from apps such as GlobalProtect. Sliccy passes the file URL to the browser without reading the file or changing Finder’s default app for it. Remote file URLs and URLs with embedded credentials remain unsupported. The app never changes the OS default without the explicit button and macOS confirmation.

### Sliccy Browser for Mac

When Sliccy Browser runs on this Mac with **Connect to Sliccy** on, Sliccy serves its tabs on a loopback DevTools endpoint, so `playwright-cli`, `curlwright` and other programs drive it as they would a Chrome with remote debugging. The browser opens no port itself; it reaches Sliccy through a socket in the app group the two apps share. Turn it off under **Settings → General → Sliccy Browser**. Release builds only. See [Sliccy Browser for Mac](docs/BROWSER-LINK.md).

### Development checks and AI review

PRs keep the native macOS tests and add Claude/Codex source reviews adapted from
`slicc-shared-web`. See [AI reviews and tooling](docs/AI-REVIEWS.md) for the required
Bedrock secret access, review limitations, and checks. `npm run lint` uses the shared
Biome preset for release/review tooling; `npm run lint:workflows` uses actionlint.
Install optional local hooks with `npm run hooks:install`. Shared Renovate rules
cover applicable dependencies with auto-merge disabled; verified CLI binary pins
still need a coordinated version/hash change.
