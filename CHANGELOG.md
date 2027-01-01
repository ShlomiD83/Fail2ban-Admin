# Changelog

All notable changes to Fail2ban Admin. Images are tagged by build date and time (`YYYY.MM.DD-HHmm`), so
entries are headed by build date rather than by version.

## 2027.01.01-2109

### Fixed
- Restoring a backup or importing a zip now says to restart the container, not reload, when it creates a filter or
  action Fail2ban can't see yet (the crazymax image links those in only when it starts). The editor already
  said so; the "Configuration changed" banner shown right after now agrees.

## 2026.12.28-1833

### Changed
- Editor: CodeMirror view updated to 6.44.5: fixes a possible endless loop while typing, and right-clicking into
  the unfocused editor keeps the selection (Dependabot ShlomiD83/Fail2ban-Admin#7).

## 2026.12.22-1223

### Changed
- webauthn (passkeys) updated to 3.1.0: stricter checks of a new passkey's attestation, clearer errors on
  malformed data; new passkeys may use ES384 keys (Dependabot ShlomiD83/Fail2ban-Admin#6).
- Editor: CodeMirror view updated to 6.44.4.
- Dependabot sends one weekly pull request per kind (Python, editor, workflow actions); security updates still
  come on their own.

## 2026.12.22-1121

### Security
- urllib3 updated to 2.8.1, which fixes proxy headers leaking through redirects and three ways a malformed
  response could exhaust memory or hang (Dependabot ShlomiD83/Fail2ban-Admin#5).

## 2026.12.20-1818

### Changed
- On desktop the Log tab is back, with the Log page and its filter buttons as before; phones keep six tabs, with
  the log under Activity and drop-down filters.
- The top bar shows every tab name from 1261 px wide (was 1501 px): the search box narrows first, and between
  1261 and 1380 px the app's name next to the logo is dropped instead. The Reload and Restart buttons show
  their words from 1515 px (was 1700 px). On desktop the tab is "Jails & Bans" again; on phones, "Jails".

## 2026.12.20-1709

### Changed
- The Log page moved under Activity (Bans, Admin actions, Log), so the top bar has six tabs again and fits a
  phone in one row.
- Log page: the kind and length filters are drop-downs, which fit a phone screen.
- The "Jails & Bans" tab is called "Jails" (on phones it said "Bans", which is now a view under Activity).

## 2026.12.20-1104

### Changed
- Log page: shows the last 100, 200 or 500 lines (200 by default) instead of up to 2000.
- Log page: the "Fail2ban seems to be already running" / "Forcing execution of the server" pair that every
  restart of the container logs is shown as a normal start-up line, no longer counted under Problems.

## 2026.12.20-1034

### Added
- A Log page with Fail2ban's own log, newest first (the last 200, 500 or 2000 lines): filter by text or by
  kind (bans, found, ignored, problems), with each address linked to its lookup. When Fail2ban logs to the
  container's output (the crazymax image), the socket proxy needs one more read-only rule,
  `GET /containers/<name>/logs`: add `|logs` to the `-allowGET` line, as in the updated `docker-compose.yml`.
  A log file (other images) is read inside the container, with no new rule.

## 2026.12.15-1219

### Changed
- Editor: CodeMirror view updated to 6.44.3 (Dependabot ShlomiD83/Fail2ban-Admin#4).

## 2026.12.12-2004

### Changed
- New look for the sign-in and two-step pages: a card on a rose backdrop (deep rose in dark mode), with
  "Use a passkey" as an outlined button under "Log in".

### Fixed
- The configuration editor colours an address or range (`192.168.2.0/24`, `::1`) as one piece; before, only
  the last parts of an IPv4 address were coloured.

## 2026.12.09-1251

### Changed
- The panel stays responsive when Docker or Fail2ban is slow:
  - Questions to Fail2ban (status, lists, settings) give up after 30 s instead of 120 s; changes (ban, unban,
    reload, restart) keep the long limit.
  - When several pages ask the same thing at once, one request goes to Fail2ban and the rest share its
    answer. Background refreshes don't wait at all if the answer is already on its way: they're told "busy"
    and try again in 5 s, keeping what's on screen.
  - 8 threads instead of 4.

  Before, a stalled Fail2ban plus a few open pages could tie up every thread, so even the health check
  couldn't answer.

## 2026.12.08-0637

### Changed
- A troubleshooting manual, [docs/troubleshooting.md](docs/troubleshooting.md), linked from the README: what
  each sign-in message and start-up error means, and how to get back in (testing the password against the
  hash, setting a new one, clearing the lockout).
- The image's health check is lighter and more patient. It sends a raw request with Python started as
  `-I -S` (no site-packages, no urllib), about half the work of before, and the container counts as
  unhealthy only after 5 misses of 10 s (about 2.5 minutes) instead of 3 misses of 5 s. A host that's
  briefly overloaded, such as a Pi transcoding video and swapping, no longer gets a healthy panel restarted
  by autoheal-style tools.

## 2026.12.04-2049

### Fixed
- The panel checks the admin password hash when it starts and refuses to start, saying what's wrong, if
  argon2 can't read it: extra lines (a prompt captured into the file), quotes, spaces, doubled `$$` in a
  file, or a damaged hash. Before, only the `$argon2` start was checked, and a broken hash showed up later as
  "Invalid credentials" for every password.
- README: a command that makes a password hash straight into the secrets file.

## 2026.12.04-2028

### Fixed
- Signing out now ends sessions by a random value in `admin/session-generation` rather than by the time, so
  a clock that jumps backwards (a Pi without a real-time clock, before NTP syncs) can no longer refuse every
  new sign-in. The check also holds with more than one gunicorn worker. Upgrading no longer signs everyone
  out; if you signed out on 2026.12.04-1456, sessions end once more and `admin/signed-out-at` is removed.
- A session ended by a sign-out elsewhere goes straight to the sign-in page, like an idle sign-out, instead
  of showing "session expired" as an error.
- `COOKIE_SECURE` accepts `0`, `no` and `off` (and `1`, `yes`, `on`) as well as `false` and `true`.
  2026.12.04-1429 treated anything but `false` as on. An unknown value keeps it on, with a warning in the log.
- Import checks the zip's entry count and directory size before opening it. Opening the file already
  builds an object for every entry, so the earlier check came too late to stop a zip with a million tiny
  entries. Zip64 files are refused (an export never needs it).

## 2026.12.04-1456

### Security
- Signing out ends every session, not only the current browser's. The session lives in a signed cookie, so a
  copy taken earlier used to keep working until it timed out; now the sign-out time is recorded in the admin
  folder (it survives a restart) and sessions that began before it are refused.

## 2026.12.04-1429

### Security
- **COOKIE_SECURE now defaults to true**: the session cookie is sent over HTTPS only. If you open the panel
  over plain `http://` from another machine, set `COOKIE_SECURE=false`; the sign-in page says so when needed.
- With passkeys on (ADMIN_RP_ID set), the panel refuses to start without SECRET_KEY, which signs the stored
  passkeys.
- Failed sign-in counts are dropped after the 15-minute window and capped at 10,000 addresses.
- Import refuses a zip with more than 5,000 entries.
- README: signing in to the panel equals running commands as root in the Fail2ban container.

## 2026.12.04-1419

### Security
- The panel refuses to start with the example compose file's placeholders: ADMIN_PASSWORD "change-me-now"
  (when no hash is set) and SECRET_KEY "generate-with-openssl-rand-hex-32", or any value starting with
  "change-me". Both are public, and a known SECRET_KEY would let anyone forge a signed-in session cookie.
- Import refuses a zip that unpacks to more than 50 MB, or whose admin passkeys file is over 2 MB, so a
  crafted zip can't use up the panel's memory.
- The content security policy adds `frame-ancestors 'none'`, `base-uri 'self'` and `form-action 'self'`.

### Changed
- README: a "Secrets in files" section (creating the files, the compose secrets block, checking with docker
  inspect), and the example docker-compose.yml shows the option, commented out.

## 2026.12.02-2108

### Added
- Secrets from files: ADMIN_PASSWORD, ADMIN_TOTP_SECRET, SECRET_KEY and ABUSEIPDB_API_KEY can be given as
  X_FILE (for example a Docker or Compose secret under /run/secrets), as ADMIN_PASSWORD_HASH_FILE already
  could. An unreadable or empty file stops the panel with a clear message.

### Fixed
- A configuration error at start-up (missing password, invalid TOTP secret, bad secret file) now stops the
  container with the message, instead of the web server restarting the app twice a second forever.

## 2026.12.02-2026

### Changed
- Builds and the weekly CVE check sign in to Docker Hub and GHCR with up to 3 tries, 15 s apart, so one dropped
  connection to a registry no longer fails the whole run.
- docker-compose.yml runs the panel hardened: read-only, a 64 MB in-memory /tmp, all capabilities dropped,
  no-new-privileges and a 256 MB memory limit. The smoke test now runs every build exactly like that.
- README security notes: TRUST_PROXY behind a reverse proxy, ADMIN_PASSKEY_ONLY, and keeping the admin
  folder private.

## 2026.12.02-1910

### Added
- Installable as an app: a web app manifest (name, icons, theme colour, display standalone, scope /), so
  Chrome and Edge on desktop and Android open the installed panel in its own window instead of a browser tab
  with an address bar. The title bar follows the light or dark theme. Reinstall an existing shortcut to get it.

## 2026.12.01-0746

### Changed
- Editor: CodeMirror updated (commands 6.11.2, search 6.7.3, view 6.44.2; Dependabot ShlomiD83/Fail2ban-Admin#1).

## 2026.11.27-1215

### Changed
- Jails & Bans, Jails: on desktop each jail is a card with banned now (large), total banned, failing now and
  total, ban time, last ban and the log files watched. On phones the list shows only the jail, banned now
  and the log files watched.

## 2026.11.27-0949

### Fixed
- Bans over time, 7 days: a ban showed under the previous day. The six-hour bars now start at midnight, so
  each day is exactly 4 bars ending with Today, and every label (in all three ranges) sits under the bars it
  names instead of being spread evenly across the chart.

## 2026.11.27-0857

### Fixed
- Recent activity: older entries show the date over the time ("25 Nov" / "07:20") instead of running into the
  coloured dot.
- Phones, Banned now: the expiry ("expires never", "expires in 30 min") sits on the IP's line, on the right;
  the jail and since are on the next line, then the buttons.

## 2026.11.27-0839

### Changed
- Faster pages, most noticeably on a Raspberry Pi. The dashboard, a jail page, the jails list and the status
  strip get everything from Fail2ban in one docker exec instead of one per question and per jail, the
  container is no longer checked before every call (only when a call fails, to explain why), and the
  container state and jail list are reused for a few seconds (forgotten at once after a ban, unban, reload
  or restart). Measured locally: dashboard 1.5 s to 0.7 s, a jail page 1.0 s to 0.4 s.

## 2026.11.26-1954

### Changed
- Each build keeps the newest 3 images on Docker Hub and GHCR (was 5), plus latest. On Docker Hub this
  needs a DOCKERHUB_CLEANUP_TOKEN secret (Read, Write & Delete); without it that step is skipped.

## 2026.11.26-1846

### Changed
- User menu: Sign out is set apart by a divider, shown in red, and asks for confirmation first.
- Dependabot updates are no longer merged or published automatically. Each pull request still gets a test
  build and smoke test, then a comment that mentions the repository owner (so GitHub notifies you) with the
  result; you review and merge it yourself (workflow renamed to dependabot-check.yml).

## 2026.11.25-1756

### Changed
- When the session ends after inactivity you land on the sign-in page with no message (the admin log still
  records it). The one-minute countdown before that is an amber heads-up instead of a red error.

### Fixed
- Phones: the status strip (Fail2ban, Config, Public IP) is centred, so the wrapped Public IP line lines up.
- The log excerpt in Recent activity and the ban history is cut at a word, marked with …, instead of
  mid-word (for example "sword mismatch").

### Added
- Screenshots in docs/screenshots, linked from the README (from a demo setup with documentation IP addresses).

## 2026.11.25-1432

### Changed
- Dashboard: the ban/unban box is its own slim card directly above Banned now, the same width, instead of
  sitting inside the Banned now card.

## 2026.11.25-1420

### Changed
- The "Ban even if it's my own address" and "Ban even if it's on the jail's ignore list" checkboxes are gone.
  A ban that hits one of those cases now opens a short "Ban anyway?" page explaining why, with Ban anyway
  and Cancel; other bans go through as before.

### Fixed
- Passkey sign-in works again after a failed attempt without reloading the page. A locked password
  manager (for example Bitwarden) could leave the first request hanging, which blocked every retry; each
  attempt now cancels the one before it, and the message suggests unlocking the password manager.

## 2026.11.25-1038

### Added
- Phones: a search button next to Reload and Restart opens the IP lookup field under the top bar, for the
  country, AbuseIPDB score and reports of any IP (desktop already has the field in the bar).

## 2026.11.25-0705

### Changed
- Top offenders lists each IP with its ban count, without the bar under it.

## 2026.11.25-0658

### Fixed
- Dashboard, Banned now: the country and AbuseIPDB score sit beside the IP instead of under it, the Why column
  is gone, and the table fits the card at every window width instead of scrolling sideways (the row buttons
  stack when the card is narrow). On phones each ban reads IP, then jail · since · expires, then the buttons,
  with nothing cut off or overlapping.
- The dashboard ban box keeps the address field, jail, Ban and Unban on one line in a narrower card.
- Top offenders: the bar under each IP (its ban count compared with the top offender) is a thin grey line
  instead of a thick crimson one.

## 2026.11.25-0622

### Added
- The sign-in pages have a Theme switch (Auto, Light, Dark) under the sign-in card, in place of the small
  corner button. Auto follows your device's setting again after you had picked one.

## 2026.11.25-0617

### Fixed
- The user menu's "Admin log" item, now called "Admin actions", opens the Activity page at the top of the admin
  actions card instead of partway down the list, with the heading and filter box in view below the top bar.

## 2026.11.25-0608

### Changed
- New colour scheme, "Charcoal and crimson", in light and dark: neutral greys, a near-black top bar and one
  crimson accent, replacing the teal "Harbor" theme. The README logos and social preview match.
- New icon and banner: a red BAN stamp on a log page, replacing the shield (apple-touch icon, README logos,
  social preview). The browser tab, top bar and sign-in pages use the stamp alone, on a transparent background.
- A jail's "Never ban" list folds like the log list: more than 3 entries show as "11 addresses", opening
  into a short scrolling list with a filter box when there are more than 10.
- The ban forms no longer show "Your address": behind the Docker network it showed the gateway, not you.

## 2026.11.25-0525

### Changed
- Phones: the six tabs fit across the screen as icons with a short name (Home, Bans, Config, Activity,
  Backups, Security) instead of a row that scrolled sideways and hid the current tab.
- A jail watching more than 3 logs shows one line, "25 files in /log/", that opens into a short scrolling
  list (in number order, with a filter box when there are more than 10) instead of every path on the page.
- The jail page drops the "Failing now" tile.

### Fixed
- Phones: page buttons sit in a row under the page title; ban, unban and lookup fields take the full width
  with their buttons sharing the row below (the lookup and new-file name fields were squeezed to a sliver).
- A jail's ban form lists both "Ban even if…" checkboxes under the Ban button.
- Dark mode: buttons that are links ("Open in editor" on a backup, "AbuseIPDB ↗", "Edit jail.d/…") had
  link-coloured text; "Open in editor" was barely readable on its teal background.

## 2026.11.24-2154

### Fixed
- The "Fail2ban is restarting" card counts the seconds live instead of staying at 0 s.

## 2026.11.24-2141

### Added
- While Fail2ban restarts, the dashboard and the jail pages show a "Fail2ban is restarting" card instead of a
  blank page, and refresh themselves; Reload and Restart show a "working" message as soon as they are clicked.
- The socket proxy in `docker-compose.yml` has a health check (healthy/unhealthy in Portainer and `docker ps`).

### Fixed
- Opening a jail's page during a reload no longer sends you back to the list with "no running jail".
- The editor no longer warns about Python actions (`action = smtp.py[...]`): they are known by their `.py` name,
  as Fail2ban refers to them, and autocomplete offers them that way.

### Changed
- The panel runs as a normal user: `PUID` / `PGID` in `.env` set the user and group (root when unset). It only
  needs write access to Fail2ban's jail.d, filter.d and action.d folders; the README explains how to check them,
  and a "Permission denied" message now points there.
- `docker-compose.yml` pulls the published image (`romekd/fail2ban-admin`, or the GHCR one) instead of building it;
  the README says where the images are and how to build your own.

## 2026.11.24-1959

First published image (amd64 and arm64, Docker Hub and GHCR).

### Added
- First version, with a top-bar layout: section tabs, IP lookup, reload, restart and the user menu in the bar, and a status strip (Fail2ban running and up to date, configuration check, public IP) on every page.
- Dashboard: a "needs attention" bar (configuration changed since the last reload, a failing configuration
  check, a jail without log files); Banned now with the ban box, when each ban expires and why; bans over time
  (24 hours, 7 days, 30 days); jails with banned and failing counts, last ban, log files and ban time; top
  offenders; recent activity; configuration and backups. Cards fill two columns by height, so there are no gaps.
- Activity: the ban history filters by text, jail, time range and "banned now", shows why each IP was banned,
  and sums up what's shown.
- Country next to every IP from an offline database (DB-IP IP to Country Lite, bundled and refreshed at every build).
- AbuseIPDB score next to every public IP and in full on the lookup page (reports, ISP, usage, domain, last
  report), using the key from the abuseipdb action or ABUSEIPDB_API_KEY; cached for 24 hours, capped per day.
- Status strip: Fail2ban running, its version and whether it's the newest release (checked on GitHub every 6 hours).
- AbuseIPDB: an "AbuseIPDB ↗" button on every banned IP and history row, on the IP lookup page, and next to
  the lookup box on Jails & Bans, opening that IP's public report in a new tab.
- Jails and bans: ban one or many IPs or networks in a jail, unban in one jail or all of them, look up an IP
  (where it's banned, why, ignoreip matches, ban history with the log lines that triggered it), per-jail page
  with the settings in force, banned IPs with time left, unban all.
- Reload all jails or a single jail without restarting, and restart the Fail2ban container, with a live status
  until Fail2ban answers again.
- Configuration editor for jail, filter and action files (CodeMirror): Fail2ban INI highlighting, autocomplete
  and hover docs for options, filter and action names, live problem markers, blurred secrets (API keys and
  tokens, also inside action arguments), unsaved edits kept in the browser, conflict detection, diff.
- Validation with Fail2ban's own configuration reader before every save, plus compilation of every regular
  expression and time value (which `fail2ban-client -t` skips); a save can reload Fail2ban right away.
- Filter tester: run `fail2ban-regex` with the edited filter against pasted lines or a mounted log file.
- Backups of every file before each save, delete, restore and import; view, diff, restore or open a backup in
  the editor; export and import the whole configuration as a zip.
- Admin login with password (argon2id hash supported), TOTP and passkeys; CSRF protection, login rate limit,
  sign-out after inactivity, admin action log.
- Manual bans of an address or network that overlaps the jail's `ignoreip` are refused unless confirmed
  (Fail2ban itself applies `ignoreip` only to automatic bans); confirmed ones are noted in the admin log.
- Docker access through a socket proxy (wollomatic/socket-proxy) in the compose file, allowing only exec,
  inspect and restart of the Fail2ban container named in `.env`; all Docker calls address that container by
  name so the rules can pin it. The smoke test runs through the proxy and checks that other requests are refused.
