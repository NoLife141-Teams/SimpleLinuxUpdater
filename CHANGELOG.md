# Changelog

All notable changes to this project are documented in this file.

The format is inspired by Keep a Changelog, and this project uses Semantic Versioning for tags like `vMAJOR.MINOR.PATCH`.

## [Unreleased]

## [v0.6.1]

### Fixed

- Report a controlled reboot as verified only after SSH returns, uptime resets and the reboot-required marker is confirmed clear. Retry an inconclusive check without resending the reboot command.
- Keep valid scheduled runs visible in previews, next-run times and missed-run history when a daylight saving transition skips local midnight.
- Preserve the newest job output when inserting the truncation marker at the log size limit.
- Match inventory tag fragments within a single tag and ignore surrounding whitespace in search and tag filters.

### Changed

- Update the SQLite driver to 1.64.0 and the container runtime base to Alpine 3.25.
- Stabilize SQLite, backup and browser tests and keep the native Ubuntu package sources during CI.

### Security

- Build with Go 1.26.12 and update the Go networking and cryptography dependencies, including golang.org/x/net 0.64.0 and golang.org/x/crypto 0.61.0.

## [v0.6.0]

### Added

- Record Maintenance batches with per-Server outcomes, retry links and account-scoped history in Status. After sign-in, direct links open the recorded batch or the exact approval plan.
- Show retained notification deliveries by destination, delivery state and job in Admin.
- Explain skipped notification deliveries with the recorded destination or eligibility reason.
- Open the source job report and still-pending exact approval plan from Admin delivery history.
- Warn about automatic backup overlaps in scheduled policy previews. Qualify Docker volume upgrades, encrypted archive restoration and rollback, batch recovery after interruption and controlled VM reboot in CI.
- Show the observed backup export, restore, or recovery cause for skipped Scheduled Runs, with the blocking job when available.
- Offer opt-in APT reconciliation alerts with the original job report in delivery history.
- Preview APT reconciliation conflicts with the current installation before confirming an archive restore.
- Restore in isolation and review scheduled maintenance, backup automation and queued notifications before resuming external work. Validate restored SSH targets and APT state in bounded batches before allowing package changes.
- Verify encrypted archives offline on a selected workspace. Inspect and recover an interrupted restore with the offline CLI, including when the active SQLite file is unreadable.
- Copy verified automatic backups to an approved off-host filesystem. Resume interrupted copies, catch up eligible archives after an outage and retry failed copies. Report recovery-point age from the archived data's capture time.
- Monitor registered archives for loss and silent corruption. Add opt-in alerts for prolonged primary storage outages, unavailable off-host storage and stale or missing off-host recovery points.

### Fixed

- Require individual removal confirmation for kept-back security plans and reserve each eligible batch retry once.
- Preserve admitted batch jobs and decisions through an interruption and retain exact historical reconciliations through audit pruning.
- Show when a batch job requires APT reconciliation and link to the original host's diagnostics when it is still in the inventory.
- Bind APT repair to the original job and SSH endpoint, including after restart or restore.
- Check the SSH host key used by the interrupted package mutation before repair and audit independently verified key rotations.
- Keep open APT reconciliation and its job report when restoring an older archive on the same installation.
- Keep APT reconciliation visible during host facts refresh and explain scheduled skips caused by it.
- Keep the verified cause of a scheduler refusal across a restart before Scheduled Runs records the skip.
- Deduplicate approval alerts by exact plan and destination. Preserve scheduled-run Server links across inventory renames.
- Preserve unresolved historical APT incidents during upgrade and require validation before resuming package maintenance.
- Check storage space before preparing a restore, retain the recovery lock on insufficient space, and resume interrupted preparation and finalization. Reject colliding restore destinations on Windows.
- Bind automatic backup approval to the validated primary mount. Refuse a replacement at the same path, preserve outage evidence, and keep online restore available while a primary backup or an Admin storage request waits on that mount.
- Validate the integrity of off-host copies before pruning protected archives. Preserve durable notification attempt admission across interruption, isolate delivery by destination and honor `Retry-After`.

### Changed

- Send compact Status snapshots, fetch host details on demand and group event-driven refreshes. Use scoped rows for eligible changes, bound job log recovery and reduce browser work when rendering updates.
- Reduce server work for targeted Status refreshes while keeping the fleet totals and row consistency check.
- Serve backup status, the archive catalog and policy previews from recorded observations. Report notification evaluation separately from delivery and show queue health per destination.
- Qualify native Windows restore and offline recovery, and exercise release ancestry with Git for Windows during CI. Update `golang.org/x/crypto`, `golang.org/x/term`, `golang.org/x/text` and Playwright.

### Upgrading from v0.5.8

- Export and verify a pre-upgrade backup with `known_hosts`, finish or cancel maintenance and retain the v0.5.8 artifacts needed for rollback.
- Revalidate an existing primary backup destination with **Save and Validate** after confirming the intended mount is present. Legacy path-only approval leaves scheduled backups suspended until this step. Run **Run Control Backup** and confirm a new archive is present and verified before resuming the schedule.
- Follow the [upgrade and rollback guide](docs/upgrading.md#from-v058-to-v060) for the backup checks and APT reconciliation steps.

## [v0.5.8] - 2026-11-11

### Changed

- Update `modernc.org/sqlite` from v1.61.1 to v1.62.0, `golang.org/x/sys` from v0.49.0 to v0.50.0, and the indirect `modernc.org/libc` dependency from v1.79.0 to v1.80.1, with refreshed transitive module checksums.
- Update the pinned GitHub Actions: `docker/login-action` from v4.7.0 to v4.8.0, `docker/setup-docker-action` from v5.6.0 to v5.7.0, and `softprops/action-gh-release` from v3.0.3 to v3.0.4. Actions remain pinned to full commit SHAs.
- Update `@playwright/test`, `playwright` and `playwright-core` from v1.64.1 to v1.65.0.

### v0.5.8 upgrade notes

- No new application database migration, required environment variable or SSH helper protocol change is introduced relative to v0.5.7. Replace the executable and web assets together and retain existing data paths.
- Export and verify a backup, then finish or cancel maintenance before restarting. Reload open browser tabs after deployment. Interrupted approvals require a fresh update check and renewed approval.
- See the [upgrade and rollback guide](docs/upgrading.md) for earlier-version requirements.

## [v0.5.7] - 2026-11-11

### Fixed

- Preserve dashboard action controls across live refreshes so keyboard focus and accessibility references remain attached to the same host and action. Update labels and permissions in place, including the selected-host panel, server table and pending package details.

### v0.5.7 upgrade notes

- No database migration, required environment variable, dependency change or SSH helper protocol change is introduced relative to v0.5.6. Replace the executable and web assets together and retain existing data paths.
- Reload open browser tabs after deployment to load the updated interface. Finish or cancel pending maintenance before restarting; interrupted approvals require a fresh update check and renewed approval.

## [v0.5.6] - 2026-11-11

### Fixed

- Recognize updates explicitly deferred by Ubuntu phased rollout in APT simulation output. Pending package lists and details display “Phased rollout · Waiting for Ubuntu” instead of “Requires full-upgrade”.
- Preserve the phased classification when full-upgrade simulation is unavailable but standard upgrade simulation reports phasing.

- Use the Ubuntu mirror hosted by kernel.org for ephemeral CI hosts and SSH/APT test targets to avoid repeated DNS failures reaching the default Ubuntu repositories; preserve APT signature verification.

### Security

- Build with Go 1.26.11, including the net/http fix for GO-2026-6859 detected by the release vulnerability check.

### v0.5.6 upgrade notes

- No database migration, required environment variable, dependency change or SSH helper protocol change is introduced relative to v0.5.5. Replace the executable and web assets together and retain existing data paths.
- Run a fresh update check after upgrading to refresh existing pending package classifications. Phased updates remain subject to Ubuntu's rollout; this release does not force their installation.

## [v0.5.5] - 2026-11-06

### Fixed

- Prevent idle automatic backup polling from taking exclusive maintenance admission when backups are disabled, suspended, scheduled for later or waiting for a retry. This avoids skipping coincident scheduled host updates and sending misleading maintenance notifications per host.
- Preserve exclusive admission for due backups, interrupted backup recovery and temporary archive cleanup, with state revalidation before operating.

### v0.5.5 upgrade notes

- No database migration, required environment variable, dependency change or SSH helper protocol change is introduced relative to v0.5.4. Replace the executable and web assets together and retain existing data paths.
- Export and verify a backup, then finish or cancel maintenance before restarting. Interrupted approvals require a fresh APT check and renewed approval.
- Previously skipped scheduled runs are not replayed automatically. Review **Admin → Scheduled Runs**, then run manual update checks for affected hosts as needed or wait for the next allowed scheduled occurrence. Keep notifications enabled to retain visibility into genuine skips. See the [upgrade and rollback guide](docs/upgrading.md).

## [v0.5.4] - 2026-11-04

### Changed

- Unify spacing, headings and control styling across Status, Manage Servers, Observability, Admin and Account.
- Prioritize server rows and common actions, with collapsible secondary fleet metrics, inventory export and bulk tools, and manual identity confirmation.
- Keep horizontal Admin section navigation on desktop and provide compact Menu and Settings pickers on mobile, retaining saved section preferences.
- Inset dropdown arrows consistently and separate expanded Admin headers from their content. Preserve native dropdowns in forced-color mode.
- Update `modernc.org/sqlite` from v1.60.1 to v1.61.1 and its transitive dependencies.
- Update `golang.org/x/net` from v0.61.0 to v0.62.0, addressing the HTML-package advisories GO-2026-6860 and GO-2026-6866; the affected packages are not imported by this application.

### Fixed

- Restore server quick filters from the secondary Status metrics.
- Render the Observability success-rate value at the correct scale with a separate severity label.
- Hide Metrics content when its Admin section is collapsed.
- Keep Escape inside a dialog from also closing the background mobile navigation.
- Open inventory bulk tools on the first selection while respecting manual closing during later refreshes.

### v0.5.4 upgrade notes

- No new application database migration, required environment variable or SSH helper protocol is introduced relative to v0.5.3. Replace the executable and web assets together and retain existing data paths.
- Export and verify a backup, then finish or cancel maintenance before restarting. Interrupted approvals require a fresh APT check and renewed approval.
- Available-update CVE scope, account permissions and Approval Scope retain their existing contracts. See the [upgrade and rollback guidance](docs/upgrading.md).

## [v0.5.3] - 2026-11-03

### Changed

- Present available updates in a searchable, paginated list with a full-width package inspector. Keep CVE coverage limitations in a quiet shared summary, paginate CVE references, and open one source proof at a time while preserving approval scopes and source qualifications.
- Reduce spacing in the available-package list and show 15 packages per page, while preserving comfortable mobile touch targets.
- Provide Previous and Next controls above and below package and CVE lists.

### Fixed

- Keep package and CVE lists still during background refreshes instead of replaying their entrance animation after pagination.

### v0.5.3 upgrade notes

- No new database migration, required environment variable, SSH helper protocol or dependency change relative to v0.5.2. Replace the executable and web assets together and retain existing data paths.
- Finish or cancel maintenance before restarting. Interrupted approvals require a fresh APT check and renewed approval. Package search and pagination do not change Approval Scope.
- CVE information remains limited to available APT updates. Missing source evidence does not establish that a package is vulnerable or safe. See [upgrade and rollback guidance](docs/upgrading.md).

## [v0.5.2] - 2026-11-03

### Changed

- Scope CVE information to available APT updates and their proposed candidate versions. Replace the installed-package scan inspector with a compact update summary and package-level CVE details, including scheduled discovery outside approval.
- Retire standalone CVE analysis, global ledger, separate remediation/risk-review APIs and periodic scan/intelligence workers. Preserve legacy SQLite/backup data; old pages redirect to Status and APIs return `410 Gone`.

### Fixed

- Report an empty update plan only after successful, complete package discovery
  tied to the current APT refresh. Failed discovery and an incomplete simulation
  fallback no longer appear as "No packages to update".
- Invalidate candidate CVE correction counts after a failed or partial APT refresh.

### v0.5.2 upgrade notes

- Finish or cancel maintenance, export and verify an encrypted backup, then
  replace the executable and web assets together. Refresh the APT package plan
  after upgrading. No new required environment variable, database migration or
  SSH helper protocol is introduced relative to v0.5.1.
- Legacy CVE records remain stored and backup-compatible but no longer feed
  Status counts. Standalone CVE/remediation APIs return `410 Gone`; update
  integrations to use the normal package discovery and approval workflow.
  Former scan/security-intelligence environment settings no longer start workers.
- Rollback restores the pre-upgrade archive into a separate old-version
  installation. See the [upgrade guide](docs/upgrading.md); earlier upgrades
  retain the applicable requirements below.

## [v0.5.1] - 2026-11-02

### Added

- Prepare immutable per-Server remediation transactions with fresh APT simulation,
  explicit Approval Scope, package-removal confirmation and drift reapproval;
  independently verify package outcomes, retain remaining findings and retry a
  failed verification without replaying maintenance. Persist attributed risk
  reviews without suppressing exposure or deferring packages.
- Start CVE analysis with bounded queues of installable security fixes and priority unpatched alerts, retaining the full ledger on demand and explicit unknown/stale evidence. Track publisher disclosure dates and persistent critical alerts, correlate CISA KEV, and show dated endoflife.date OS/upstream application support calendars without conflating distro backports or extended entitlements.
- Corroborate Ubuntu OSV matches with exact source/release status from the official Ubuntu Security Tracker within the existing bounded advisory enrichment worker.

### Changed

- Make CVE actions easier to scan with compact server/component/status columns, readable support dates, contextual detail controls and a lighter header. Retain per-row accessible identities, dated evidence and explicit unknown/partial states.

- Simplify CVE analysis into three decision tabs with shared server/search filters, active-queue pagination, inline full-width evidence, and scan-quality warnings grouped by host. Move the complete investigation ledger to `/vulnerabilities/all`, retaining old deep links and the existing correction/approval safeguards.

### Fixed

- Preserve a pending correction-plan search when independent verification refreshes
  the recorded package evidence in the background.
- Reload whole-server CVE estimates and package rows after independent verification,
  including partial or failed attempts, so completed fixes leave the current plan.
- Preserve the displayed Approval Scope and removal confirmation across reads
  and rejected commands for the same immutable plan; reset both on a new plan.
- Refresh changed verification admission messages while an operation remains
  queued, and clear recovered read errors without hiding rejected commands.
- Keep CVE action and ledger labels in English, consistent with the rest of the application, including accessible names and calendar date formatting.

- Recover recognized application lifecycle evidence from legacy recorded installed CVE findings when raw inventory is missing or trimmed, with explicit partial historical provenance and unknown conflicting versions.
- Separate source-package CVE matches from observed binary/kernel applicability,
  retain header and inactive-image signals, and identify external container-host
  kernel responsibility with explicit OS-package-only scan scope.

- Resolve installed CVE findings only from complete stable per-package evidence,
  independently of unrelated unknown packages or advisory enrichment failures;
  retain closure proofs and distinguish current, unverified and resolved history.

- Preserve release/source-specific distribution triage separately from CVSS in
  installed and approval CVE scans; show current vendor-confirmed, review,
  qualified and withdrawn matches without inventing runtime exploitability.

### v0.5.1 upgrade notes

- From v0.5.0, startup adds remediation-history/risk-review tables and additive
  CVE evidence. Existing records stay readable; missing evidence remains unknown
  until a fresh scan. No new required environment variable or helper protocol.
- Back up and verify before replacing the executable and web assets together.
  Finish or cancel pending maintenance first; interrupted approval needs a fresh
  plan. Rollback restores the pre-upgrade archive into a separate old-version
  installation. Earlier upgrades retain the v0.5.0 requirements below.
- See the [v0.5.1 qualification record](docs/release-v0.5.1-readiness.md).
  Preparation does not tag, publish or deploy a release.

## [v0.5.0] - 2026-10-29

### Added

- Named local accounts with reader/operator/administrator permissions, optional
  confirmed TOTP MFA, single-use recovery codes, scoped expiring personal API
  tokens, and a versioned operational API with an OpenAPI contract.
- Account administration, isolated sessions and exclusive local CLI recovery
  with atomic credential/session revocation and audit attribution.
- Persistent installed-package vulnerability scans with coverage and freshness,
  severity, remediation objectives, cancellation and restart reconciliation;
  packages without an available upgrade remain visible.
- Opt-in verified encrypted automatic backups with daily/weekly scheduling,
  bounded retention, restore suspension and an administrator archive catalog
  for downloading and reverifying registered encrypted archives.
- Persistent operational notification conditions, delivery diagnostics and
  optional grouped reminders for approval, reboot and backup events.
- Versioned per-Server/tag application post-check profiles for bounded remote
  systemd and HTTP health probes, with blocking and warning-only outcomes.
- CSV/JSON inventory import with normalized previews, row selection, atomic
  creation and disabled-by-default entries; atomic bulk tag/availability
  administration for up to 1,000 explicitly selected Servers.
- Inventory JSON v1 and complete filtered audit JSON/CSV exports without secrets.
- Managed SSH helper export from binaries/Docker and read-only onboarding
  diagnostics that validate prerequisites before saving inventory and trust.
- Expiring Server and policy Package Deferrals with mandatory reasons,
  authenticated authors, cumulative inheritance and immutable audit snapshots.
- Executable deferral-safe plans for all four Approval Scope choices, renewed
  consent on drift/expiry, and a protocol 3 root-helper guard that checks direct,
  dependency and removal changes before dpkg starts.
- One-time and monthly numeric/last-day schedules, explicit canary selection,
  short-month diagnostics and durable rollout membership across edits/restarts.
- Public minimal `/healthz` and `/readyz` probes and authenticated installation
  diagnostics, plus Docker health probes and deployment guidance.
- Reproducible Dashboard Projection measurements for 10, 100 and 1,000 Servers,
  authenticated API/browser/SSE benchmarks and payload/SQL/allocation CI budgets.
- Provenance-pinned v0.4.16 migration, restart and real encrypted-backup
  export/restore qualification, with an independent diagnostic negative control.
- Real isolated SSH/APT qualification on Debian 13 and Ubuntu 24.04 in PR CI;
  the extended matrix covers Debian 12 and Ubuntu 22.04/26.04 too. Package
  Deferral positive/negative controls exercise source-generated helper bytes.

### Changed

- Isolate Admin, Status and Manage browser effects behind explicit adapter
  lifecycles and run browser scenarios against independent disposable installs.
- Reuse Status snapshots within a render, bound bulk preview work, and recover
  followed jobs after SSE reconnects; unopened terminal output stays on demand.
- Align responsive navigation, form actions, confirmations, file inputs, dates
  and informative metadata contrast across Status, Manage, Admin and Account.
- Return role-aware access-refusal pages with permitted navigation for human
  pages while preserving the operational API authorization contract.
- Update Playwright and pinned Docker setup/login actions; share a bounded
  startup-readiness wait across the disposable container and VM CI harnesses.

### Fixed

- Restore macOS release compilation for administrator recovery by using the BSD
  input-flush mask without relying on an unavailable Go binding constant; CI now
  cross-compiles that recovery path before release.
- Preserve accepted inventory-import focus through viewport changes without
  overriding newer navigation/editor focus, and correct mobile layout overflow.
- Make Account commands and sensitive-action reauthentication reliable, including
  form feedback and targeted session isolation.
- Bound admitted JSON requests and backup transfers without admitting partial
  mutations or weakening restore validation.
- Keep first-connection SSH diagnostics out of the disposable VM ownership
  marker check while retaining strict fixture identity verification.
- Prevent transient startup HTTP 503 responses from failing SSH/APT CI before
  the disposable application leaves maintenance mode; permanent errors, exited
  containers and exhausted startup deadlines still fail qualification.

### Upgrade notes

- Export and verify a pre-upgrade backup before replacing the application. Follow
  the [Docker/binary upgrade and rollback procedure](docs/upgrading.md); rollback
  restores that archive into a separate old-version installation and does not
  start an old executable on the migrated database. Interrupted queued/running
  approvals require a fresh scan and approval before maintenance.
- The initial account keeps its ID, username, password hash and data and becomes
  administrator. Old sessions are signed out once; setup stays closed. New
  sessions survive restarts. No additional environment variables are needed.
- Restores invalidate browser sessions and personal API tokens, discard archived
  recovery codes/enrollment and advance the installation epoch so old in-flight
  authentication cannot recreate a session. Enabled authenticators remain usable
  after the current/adjacent TOTP steps expire; the separate metrics credential
  retains its existing restore contract. See [account/API guidance](docs/personal-api.md).
- Servers using package deferrals require the current protocol 3 managed root
  helper, including root SSH connections. An absent or older helper blocks the
  protected operation; no unprotected APT fallback is used. Review the
  [helper requirements](docs/usage.md#package-deferrals) before enabling rules.
- The additive migration creates `package_deferrals` and
  `package_deferral_snapshots`. Existing installations start without rules.
  The package-deferral migration adds no environment variables.
- Policy schema migration is additive. Existing daily/weekly policies retain
  automatic canaries. A consumed one-time policy cannot be rearmed by editing it;
  create a new policy for another operation. See the [schedule and recovery
  rules](docs/usage.md#policy-schedule-cadences-and-recovery), including the
  conservative first observation of rollouts active before upgrade.

Pre-tag qualification and limitations are recorded in the
[v0.5.0 release readiness record](docs/release-v0.5.0-readiness.md).
Preparation does not create a tag, publish a GitHub Release or push an image.

## [v0.4.16] - 2026-10-23

### Upgrade notes

- Upgrades from v0.4.15 require no database schema migration, configuration
  change, SSH helper update, or API request changes. Follow the applicable
  earlier notes when upgrading from an older version.
- A pending update can require a new approval when a selected package's
  installed or candidate version, repository source, or execution selector
  changes during approval. Review the refreshed plan before confirming again.

### Security

- Require renewed consent when selected package execution facts change during
  approval, even when package names remain the same. Preserve the job and plan
  generation checks, and keep CVE-only background enrichment from invalidating
  an otherwise unchanged plan.
- Update the canonical Go toolchain and Docker builder from 1.26.9 to 1.26.10
  for the `crypto/x509` security fix tracked as GO-2026-6809.

Pre-tag qualification and limitations are recorded in the
[v0.4.16 release readiness record](docs/release-v0.4.16-readiness.md).

## [v0.4.15] - 2026-10-20

### Upgrade notes

- Upgrades from v0.4.14 require no database schema migration, configuration
  change, or SSH helper update. Follow the applicable earlier notes when
  upgrading from an older version.
- Cleanup is opt-in: create a separate **Autoremove (automatic cleanup)** policy
  in Admin and review its targets, timezone and schedule. An enabled policy
  removes unused dependency packages automatically, without per-run approval.
  Existing update and scan policies keep their behavior.

### Added

- Schedule independent daily or weekly `apt autoremove` policies for selected
  servers or tags. Cleanup reuses maintenance admission, no-run windows, staged
  rollouts, persisted jobs, reports, and scheduled-run audit/notification history.
  Existing policies retain their behavior; cleanup must be explicitly configured.

### Fixed

- Keep scheduled cleanup success and failure events out of scan-health history
  so autoremove does not reset pending/security package counts to zero or produce
  misleading scan outcomes in Observability. Cleanup audit events, reports and
  failure notifications remain available.

### Changed

- Stabilize the scheduled-cleanup browser regression by waiting for completed
  policy saving before editing the next draft.

Pre-tag qualification and limitations are recorded in the
[v0.4.15 release readiness record](docs/release-v0.4.15-readiness.md).

## [v0.4.14] - 2026-10-19

### Upgrade notes

- Upgrades from v0.4.13 require no database schema migration, configuration
  change, new SSH helper installation, or API approval changes. Installations
  upgrading from older versions must also follow the applicable earlier notes.
- Adding a server in Manage now requires verified SSH access and prerequisite
  checks. Non-root accounts need the existing managed helper and passwordless
  maintenance permissions before onboarding; the assistant does not install them.
  Existing inventory entries and the compatible inventory-import API are retained.

### Added

- Guide new server creation through SSH connection details, explicit fingerprint
  confirmation, read-only prerequisite checks, and final review. Verify Debian
  or Ubuntu, APT/dpkg tools, maintenance permissions, disk space and unfinished
  package configuration before saving; repeat checks at creation and save the
  selected credential together with the inventory entry.

### Changed

- Update Go from 1.26.6 to 1.26.9 and `golang.org/x/crypto` from 0.57.0 to
  0.58.0, `golang.org/x/net` from 0.59.0 to 0.61.0, and their transitive
  `x/sys` and `x/text` dependencies.
- Update Playwright from 1.63.0 to 1.64.0 and the pinned setup-node and
  upload-artifact actions to 7.1.0 and 7.0.2 respectively.
- Stabilize the restore preparation-failure regression test by matching the
  production SQLite connection limit and forcing notification retry overlap.
  Production restore behavior is unchanged.

Pre-tag qualification and limitations are recorded in the
[v0.4.14 release readiness record](docs/release-v0.4.14-readiness.md).

## [v0.4.13] - 2026-10-02

### Upgrade notes

- Upgrades from v0.4.12 require no new SSH helper installation, configuration,
  database schema migration, or API approval changes. Installations upgrading
  from older versions must also follow the applicable earlier upgrade notes.

### Fixed

- Update the SQLite driver to handle faults when reading a WAL shared-memory
  file as database I/O errors rather than crashing the process, and improve
  argument binding for statements with large numbers of parameters.

### Changed

- Update `modernc.org/sqlite` from 1.58.0 to 1.60.1 and align its required
  `modernc.org/libc` dependency to 1.77.1. The embedded SQLite version remains
  3.53.4; these are driver and runtime dependency updates.
- Update the pinned Docker setup, QEMU, Buildx, and build/push actions, including
  protection against workflow command injection in build metadata logs.

Pre-tag qualification and limitations are recorded in the
[v0.4.13 release readiness record](docs/release-v0.4.13-readiness.md).

## [v0.4.12] - 2026-09-20

### Upgrade notes

- Upgrades from v0.4.11 require no new SSH helper installation, configuration,
  or API approval changes.

### Fixed

- Keep large encrypted backup exports and restores within distinct archive,
  ciphertext, envelope, and extracted-data limits so valid near-limit backups
  are accepted without weakening decompression safeguards.
- Allow long-running backup transfers without disabling bounded HTTP timeouts
  for ordinary application requests.
- Replace and remove SSH host-trust entries atomically, preserving the existing
  file when a temporary write cannot be created.
- Improve Status-page readability, state colors, responsive metrics, and action
  visibility while removing redundant healthy recommendations and empty bulk
  action controls.

### Changed

- Update `golang.org/x/crypto`, `golang.org/x/net`, and their transitive Go
  dependencies.
- Retain CI, release, and security-audit diagnostic artifacts for one day.

Pre-tag qualification and limitations are recorded in the
[v0.4.12 release readiness record](docs/release-v0.4.12-readiness.md).

## [v0.4.11] - 2026-09-09

### Upgrade notes

- Existing servers remain enabled after upgrading. Disabled servers retain their
  configuration and history; re-enable them in Manage Servers to resume maintenance.
- Upgrades from v0.4.10 require no new SSH helper installation or API approval
  changes. Installations upgrading from older versions must also follow the
  v0.4.10 upgrade notes below.

### Security

- Reject in-flight login attempts when password rotation or session revocation
  invalidates their authentication generation before session commit.
- Close Dashboard event streams when their session is revoked, expires, cannot
  be read, or belongs to a replaced application runtime.

### Added

- Enable and disable servers in Manage Servers without deleting their configuration or history. Disabled servers are excluded from scheduled maintenance and automatic refreshes, and manual maintenance is blocked until they are re-enabled. The Status page shows enabled servers by default, with a remembered filter for disabled or all servers.

### Fixed

- Let Status-page metric labels wrap without overlapping their values while keeping numbers aligned across each row.
- Exclude disabled servers from policy previews and occurrence counts, with a
  clear reason in the preview's skipped-host list.
- Preserve failed-canary gates when server inventory changes, and continue delayed
  rollout waves across later schedule occurrences without losing the original
  occurrence in job and audit records.
- Apply no-run windows when delayed work is admitted, and display each wave's
  actual release time and predecessor requirement in the Status page.
- Accept server names containing encoded slashes, percent signs, plus signs, and
  spaces without routing or double-decoding errors.
- Preserve operational counts, durations, failure details, and health-check
  statuses when large audit metadata is truncated.
- Serialize timezone persistence and runtime publication so concurrent changes
  cannot leave stored settings and scheduler behavior inconsistent.

### Changed

- Update SQLite, Playwright, and pinned CI/release actions.

Pre-tag qualification and limitations are recorded in the
[v0.4.11 release readiness record](docs/release-v0.4.11-readiness.md).

## [v0.4.10] - 2026-09-07

### Upgrade notes

- Existing non-root SSH targets need **Enable apt** once to install the updated
  typed helper operations. An outdated helper fails closed with that guidance.
- API clients must send the displayed `job_id` and `approval_generation` when
  approving or cancelling a pending update; stale decisions are rejected.

### Fixed

- Preserve action ownership through job completion and reject delayed status
  publication from older jobs or revisions.
- Require reconciliation after SSH transport loss when an APT mutation may have
  started; never replay a command with an unknown outcome. Bound SSH negotiation
  and propagate cancellation through connection and reconnect.
- Prevent in-flight requests from recreating revoked or expired sessions.
- Rediscover packages and rerun health and disk checks after approval. Changed
  package plans require renewed approval, and typed helper operations prevent
  unapproved removals. Reject stale CVE enrichment for an older approval plan.
- Invalidate host facts after endpoint changes while preserving rename continuity.
- Stream package maintenance output into stored logs, bound live previews, and
  fail explicitly when output needed for parsing exceeds its limit.
- Load inventory only during runtime composition, avoiding database access from
  package initialization.

- Bind every approval and cancellation to the displayed job and approval
  generation, rejecting stale decisions from other tabs without changing the
  current plan.
- Commit the waiting job before displaying an approval plan; stop with a
  persistence error if that write fails.
- Preserve complete stored job output when approving or cancelling an update.
- Recheck allowed server status atomically when admitting an action, preventing
  a controlled reboot from bypassing a newly required reconciliation.
- Close SQLite users before restore snapshots and file replacement. Keep
  maintenance active and retain private rollback files beside the database when
  recovery cannot be completed; document the operator recovery procedure. Stage
  the active restore marker before replacing the database so interrupted file
  replacement stays blocked on restart.
- Give seeded demo pending approvals their matching job identities and nonzero
  generations so approval and cancellation remain usable.
- Qualify both container architectures using the containerd image store and scope
  the optional release token to GitHub release operations.

Pre-tag qualification and limitations are recorded in the
[v0.4.10 release readiness record](docs/release-v0.4.10-readiness.md).

## [v0.4.9] - 2026-09-07

### Security

- Reject notification redirects and apply the current destination policy to
  stored and restored generic webhooks. Preserve invalid destinations encrypted
  but disable delivery until the operator replaces them with a compliant URL.
- Harden Docker persistence ownership repair with a root-owned helper that uses
  descriptor-relative, no-follow operations on known persistence paths instead
  of recursively changing ownership of application-writable content.
- Refresh Alpine runtime packages during release builds and require OS and Go
  binary vulnerability scans of the exact candidate image before promotion.
  Runtime cache invalidation ensures package upgrades execute on each build.

### Added

- Persist a scheduler checkpoint and record the latest missed occurrence per
  enabled policy within a seven-day recovery horizon as `scheduler_missed`.
  Historical occurrences are skipped, never replayed as package work; first use
  initializes the checkpoint without manufacturing earlier history.

### Fixed

- Canonicalize IPv4 and IPv6 server literals for SSH endpoint identity and
  managed `known_hosts` operations so equivalent textual forms cannot bypass
  the normalized `host + port` uniqueness rule, while preserving submitted
  spelling for persistence and OpenSSH matching compatibility.
- Keep authenticated Dashboard SSE streams alive beyond the global HTTP write
  timeout by renewing a bounded stream-specific deadline on every event and
  heartbeat, while retaining the existing timeout for normal HTTP routes.
- Make SSH-backed maintenance cooperate with application shutdown after the
  existing runner grace period. Interrupted package mutations retain the
  non-retryable reconciliation path rather than being replayed automatically.
- Recover transient failures to persist maintenance release state through
  bounded retries and the next admission attempt, without admitting work before
  the inactive state is durable or allowing a stale lease to clear newer work.
- Prune host-facts refresh retry state when servers leave inventory so a newly
  created server with the same name does not inherit an obsolete retry delay.
- Require persisted, current-configuration rollout origins before continuing
  older canary/wave occurrences; do not admit occurrences before policy creation.
- Reload the restored application timezone before rebasing the scheduler and
  resuming services, without requiring an application restart.
- Keep server rows stable during live maintenance updates. The default is
  alphabetical; explicit status sorting captures its order when requested.

### Changed

- Qualify an attempt-specific Docker candidate on amd64 and arm64, record its
  version/commit/digest association in `publication.json`, then promote that same
  digest to the official version and, when eligible, `latest`. Retries reuse the
  recorded digest and cannot replace an already published official version.
- Audit the distributed `latest` digest weekly on both architectures without
  rebuilding it. Keep vulnerability findings separate from source-code audits.
- Add Docker validation before merge, preserve Docker/archive/Playwright
  diagnostics, stream release-validation progress, and retain strict coverage,
  provenance, security and required-check gates.
- Pin CI actions and the QEMU helper, repair Playwright cache handling, align
  notification SQLite test setup with production, and stabilize UI tests under
  reduced motion.

### Compatibility / migration

- Back up persistent data before upgrading. Docker still runs the application
  as `app`; persisted symlinks or unsafe traversal in ownership-repair paths now
  cause startup to fail rather than being followed with root privileges.
- Generic webhook endpoints must accept the configured URL directly without a
  redirect. Replace a disabled legacy destination before re-enabling delivery.
- Missed scheduler history is informational; upgrading does not replay missed
  maintenance. The Maintenance priority sort control is removed; attention and
  reboot panels continue to identify work needing operator attention.

### Validation

- Pre-publication checks and their limits are recorded in the
  [v0.4.9 release readiness record](docs/release-v0.4.9-readiness.md).
  Preparing this release does not publish a tag, GitHub Release or image.

## [v0.4.8] - 2026-09-03

### Security

- Replace generic passwordless `apt`/`apt-get` sudoers grants with a root-owned,
  typed SimpleLinuxUpdater helper; resolve every package selector to one exact
  cached package/architecture, reject raw APT options/hooks, removal or pattern
  selectors, and inherited package-manager configuration, and migrate or remove
  sudoers files only after strict owner marker and legacy-content checks.
- Require release tags to signal a separate release workflow, prove the tagged
  commit belongs to `origin/main`, and pass the complete release gate before any
  GitHub Release or container publication; pin release-chain actions by commit.
- Update `golang.org/x/crypto` and related Go dependencies to their current
  compatible patch baselines.

### Added

- Refresh host facts through successful scheduled-scan SSH sessions and add a
  sequential periodic worker with pre-expiry jitter, bounded retry backoff,
  maintenance coordination, and explicit audit outcomes.
- Add a versioned Go coverage floor to normal CI and the release gate, plus
  architecture tests for release lineage and Go toolchain alignment.

### Changed

- Make `go.mod` the canonical Go toolchain version and verify the Docker builder
  remains aligned with it while preventing independent Dependabot Docker bumps.
- Drive uncertain-outcome reconciliation from explicit typed command effects
  instead of parsing APT command strings, without changing operator workflows.
- Split HTTP lifecycle, security/listener configuration, SSH transport wiring,
  and Admin session-IP interaction into focused modules without changing routes,
  middleware order, status codes, or UI behavior.

### Fixed

- Parse `DEBIAN_UPDATER_KNOWN_HOSTS` with native Unix and Windows path-list
  semantics for both reads and the first managed write target.
- Default direct binary launches to `127.0.0.1:8080`, validate listener values at
  startup, and keep Docker compatibility through an explicit `:8080` image value.
- Treat only a normalized SSH `host + port` pair as a duplicate server endpoint,
  allowing the same host on distinct ports while preserving unique server names.
- Close composed notification workers deterministically in database-backed tests
  so cleanup cannot race SQLite or temporary-directory teardown.

### Compatibility / migration

- Existing non-root targets that still use `/etc/sudoers.d/apt-nopasswd` should
  run **Enable apt** once after upgrading. SimpleLinuxUpdater installs
  `/usr/local/sbin/simplelinuxupdater-root-helper` and
  `/etc/sudoers.d/simplelinuxupdater`; it migrates the legacy file only when the
  complete content is recognized as the exact app-generated rule. Customized or
  administrator-managed legacy files are never overwritten or removed.
- Direct binary deployments now listen on loopback by default. Set
  `DEBIAN_UPDATER_LISTEN_ADDR` explicitly for a controlled LAN, VPN, or reverse
  proxy bind; the Docker image continues to bind `:8080` explicitly.

### Validation

- Record automated, Docker, migration, and disposable-host release gates in
  [the v0.4.8 release readiness record](docs/release-v0.4.8-readiness.md) and
  [release smoke result](docs/release-v0.4.8-smoke.md).

## [v0.4.7] - 2026-08-05

### Changed

- Turn the existing Status maintenance timeline into a recommendation-first
  queue, while preserving explicit name and status sorting.
- Align stale-facts attention counters, quick filters, and accessibility labels
  so both stale and unknown host facts consistently require refresh.
- Simplify Status around one primary attention surface and move approval,
  audit, tag, and command-history context into collapsed supporting details.
- Show eligible-host counts and persistent executed/skipped/failed results for
  immediate Status bulk actions without adding a review modal.
- Keep the selected-host inspector visible in a bounded desktop column and
  place it directly after the maintenance timeline on mobile.
- Keep degraded Status synchronization visible beside the maintenance timeline,
  including affected sources and the age of their last successful refresh.
- Update the Playwright test dependency from 1.62.0 to 1.62.1.

### Fixed

- Remove wall-clock scheduling assumptions from the notification outbox wake
  retry regression test so loaded CI runners cannot report a false failure.

### Validation

- Record the automated, Docker, and disposable-host gates in
  [the v0.4.7 release readiness record](docs/release-v0.4.7-readiness.md) and
  [release smoke result](docs/release-v0.4.7-smoke.md).

## [v0.4.6] - 2026-08-04

### Changed

- Stream encrypted Backup export and restore intermediates through bounded private
  temporary files, reuse AES-GCM payload buffers, and preserve the existing
  `.slubkp` v1 format while reducing allocation growth to approximately one copy
  of the payload.
- Compact and gzip the initial Status projection, skip fleet-wide command-history
  collection, and load the selected server's eight newest commands on demand.
- Cancel abandoned Dashboard projections promptly and admit only one heavy SQLite
  projection at a time so timed-out refresh bursts do not delay lightweight APIs.
- Coalesce concurrent identical OSV package-version queries while preserving
  independent caller cancellation and retry behavior.
- Treat the SSH timeout for lock-protected APT commands as an inactivity window,
  so regular package-manager output extends the current attempt without extra
  lock probes or unsafe command replay, with one bounded quiet-finalization
  window after prior progress when the package-manager lock has been released.

### Fixed

- Scope canary rollout history to the exact policy occurrence so unrelated newer
  runs cannot hide a successful canary and leave the next wave waiting.
- Select the latest update job independently for every current server and reject
  stale or unscoped secondary Status responses without discarding accepted data.
- Reject duplicate, unknown, non-canonical, and non-regular Backup archive entries
  before verification or restore can apply an ambiguous payload.
- Exclude all local `.tmp*` workspaces from Docker build contexts so disposable
  smoke data cannot enter builder layers or caches.

### Validation

- Record the automated, Docker, backup round-trip, and disposable-host gates in
  [the v0.4.6 release readiness record](docs/release-v0.4.6-readiness.md) and
  [release smoke result](docs/release-v0.4.6-smoke.md).

## [v0.4.5] - 2026-08-03

### Changed

- Make Status recommendations depend on fresh, complete host facts and typed
  failure evidence before presenting maintenance guidance or declaring a host
  healthy.
- Block manual and scheduled SSH-backed maintenance before job creation when
  effective authentication or trusted host-key configuration is incomplete.
- Use APT simulation archive and installed-size facts for the plan-aware disk
  gate, with split-filesystem checks and the existing package formula as a safe
  fallback.
- Recommend the existing **Enable apt** workflow directly when an outdated sudo
  policy rejects the current non-interactive APT command set.
- Persist admitted notifications in a redacted SQLite outbox so pending and
  retrying deliveries survive restarts without storing destination credentials.
- Limit Status command history fairly to the eight newest commands for each
  current server instead of applying a global audit-row cap first.

### Fixed

- Keep Scheduled Run reconciliation active across transient job-manager and
  SQLite failures, claim terminal effects once, and reconcile rollout gates from
  authoritative job state.
- Remove artificial SQLite writer contention from the notification outbox
  retention test so the race-enabled CI gate tests periodic pruning
  deterministically.

### Validation

- Record the automated, Docker, and disposable-host requirements in
  [the v0.4.5 release readiness record](docs/release-v0.4.5-readiness.md) and
  [release smoke result](docs/release-v0.4.5-smoke.md).

## [v0.4.4] - 2026-08-02

### Added

- Persist uncertain APT outcomes as `needs_reconciliation`, block further package
  mutations, and provide an explicitly confirmed APT/DPKG inspection and repair job.
- Add a per-server Recommended action signal to Status, including Monitor APT,
  Repair package state, Review approval, Reboot and verify, and Healthy guidance.
- Add an explicitly confirmed controlled reboot job that never replays the reboot
  command and verifies SSH recovery, uptime reset, and the reboot-required flag.
- Add a second disk-space gate after APT simulation whose reserve scales with the
  planned package count and newly installed packages, before approval can begin.
- Make the unattended APT/dpkg strategy explicit for updates, upgrades, repair,
  and cleanup, including deterministic conffile and service-restart behavior.
- Add persistent canary-and-wave policy settings with deterministic server order,
  delayed batch release, success gates, failure stops, and rollout preview labels.

### Changed

- Align active operator, security, deployment, troubleshooting, QA, and release
  documentation with the current maintenance workflows and immediate Status bulk
  actions; add a documentation map that separates current guidance from historical records.

### Fixed

- Keep a lock-confirmed APT mutation attached beyond the previous three-checkpoint
  limit, publish cumulative liveness checkpoints with lock-holder PIDs, and prevent
  an ambiguous timeout from replaying a second APT mutation against the first
  process's lock.

### Validation

- Record the automated, Docker, and disposable-host requirements in
  [the v0.4.4 release readiness record](docs/release-v0.4.4-readiness.md) and
  [release smoke result](docs/release-v0.4.4-smoke.md).

## [v0.4.3] - 2026-07-30

### Changed

- Refresh the README product demo to reflect the current operator interface.

### Fixed

- Keep long-running mutating APT commands alive across bounded timeout
  checkpoints while package-manager locks confirm that work is still active,
  including compatibility with the legacy lock-probe sudoers rule.
- Skip update-complete notifications when a successful run did not actually
  install an upgrade.

### Validation

- Complete the local, CI, Docker, and targeted release gates recorded in
  [the v0.4.3 release readiness record](docs/release-v0.4.3-readiness.md) and
  [release smoke result](docs/release-v0.4.3-smoke.md).

## [v0.4.2] - 2026-07-30

### Added

- Add native Discord and Telegram notification destinations with encrypted credentials, independent enablement and test delivery, destination-aware diagnostics, and formatted messages.

### Validation

- Complete the local, CI, Docker, and targeted notification gates recorded in
  [the v0.4.2 release readiness record](docs/release-v0.4.2-readiness.md) and
  [release smoke result](docs/release-v0.4.2-smoke.md).

## [v0.4.1] - 2026-07-29

### Added

- Add a navigable Admin workspace with protected drafts, explicit data-freshness states, standardized danger confirmations, a searchable timezone picker, recent administrative activity, and richer password and session controls.
- Add temporary session-IP reveal, restore-readiness review, backup recovery health, notification webhook diagnostics, and complete Metrics API credential lifecycle management.
- Add scheduled-policy occurrence previews, conflict explanations, and investigable scheduled-run history.
- Add an actionable Observability investigation workspace with fleet severity and confidence signals, host and fleet trends, chart axes and tooltips, shareable filters, pagination, and CSV export.

### Changed

- Bring Manage Servers to the same interaction model as Admin, with explicit authentication posture, improved credential and known-host workflows, responsive inventory controls, modal focus and scroll isolation, and section navigation that follows the visible workspace.
- Refine Admin layout context and accessibility focus states while keeping section controls and adjacent action groups consistently aligned.
- Stream `apt autoremove` output while it runs so operators can follow cleanup progress without waiting for command completion.
- Refresh Go, npm, and GitHub Actions dependencies and expand Dependabot coverage across the supported dependency ecosystems.

### Fixed

- Abort SSH host-key scans before authentication when the request is cancelled and remove request-sized repository allocations identified by CodeQL.
- Preserve accepted frontend state through delayed or failed Admin, Manage, Observability, notification, backup, policy, and session requests.
- Fix Manage metric alignment, disclosure chevrons, unwanted section-heading focus outlines, modal background scrolling, and stale section highlighting.
- Stabilize Observability trend bucketing, investigation state, failure semantics, chart rendering, and responsive layout behavior.

### Validation

- Complete the local, CI, Docker, and disposable-host gates recorded in
  [the v0.4.1 release readiness record](docs/release-v0.4.1-readiness.md) and
  [release smoke result](docs/release-v0.4.1-smoke.md).

## [v0.4.0] - 2026-07-26

### Added

- Add ordered SQLite job-log fragments with stdout/stderr preservation, live SSE delivery, bounded compatibility previews, authenticated pagination, automatic retention, explicit expiration/truncation reporting, and backup/restore validation.
- Add distribution-verified CVE assessment through OSV for Debian 12/13 and Ubuntu 22.04/24.04/26.04, including source-package identity, cached version queries, official advisory links, explicit unknown coverage for third-party origins, and a visible provenance warning when APT no longer exposes the installed version's origin.

### Changed

- Stream APT upgrade output as it is produced so long-running operations expose current progress without waiting for command completion.
- Replace changelog-based CVE badges with confirmed installed-version findings split between vulnerabilities fixed by the available update and vulnerabilities that remain affected afterward.
- Refresh Go dependencies and GitHub Actions baselines used by CI and release workflows.

### Fixed

- Keep the pending-updates drawer usable when package details are wider than the available viewport.
- Require the selected APT index's local `InRelease` file to validate against the Debian or Ubuntu archive keyring before reporting official CVE coverage.

## [v0.3.0] - 2026-07-20

### Added

- Add interactive single-host and bulk maintenance actions to the Status dashboard, with eligibility checks, review screens, typed confirmations, and deterministic frontend interaction state.
- Add running and latest-installed kernel facts so operators can identify reboot drift directly from host health details.
- Add Global SSH Credential status and fallback handling, richer known-host trust management, audit-detail copying, and development-only browser annotation support.
- Add explicit application-level interaction and lifecycle components for Status, Manage, Admin, Observability, scheduled policies, authentication, backups, notifications, jobs, server inventory, host health, and runtime composition.

### Changed

- Redesign the operator application shell and Status/Manage surfaces for denser maintenance visibility, clearer progress animation, responsive action layouts, and consistent accessible controls.
- Separate Dashboard Projection collection from presentation consumption and move package discovery, host inspection, scheduling, action admission, and runtime status decisions behind focused services.
- Strengthen CI with frontend unit coverage, complete Playwright coverage, reduced redundant Go jobs, and updated GitHub Actions dependencies.
- Upgrade `modernc.org/sqlite`, `golang.org/x/crypto`, and the container build toolchain baseline used by this release.

### Fixed

- Prevent failed runner admission, scheduled-run persistence errors, shutdown races, approval waits, and panicking runners from leaving jobs or hosts stuck in active states.
- Preserve prior runtime status when work never starts, bound action-runner shutdown, and avoid persisting incomplete host facts after request cancellation.
- Make known-host replacement atomic, keep stale-key removal available while remote scans fail, and preserve large integer values in audit metadata.
- Fix backup-restore rollback and admin refresh races, scheduler drain ordering, job/runtime synchronization, and action-conflict handling.
- Fix transient dashboard overflow, clipped maintenance actions, inconsistent bulk-button states, approval-table header overlap, and multiple Manage-page status and modal layout defects.

### Validation

- Complete the automated release gate, Docker runtime check, and disposable-host smoke documented in [the v0.3.0 release smoke result](docs/release-v0.3.0-smoke.md).

## [v0.2.9] - 2026-06-22

### Added

- Add scheduled policy target previews so operators can confirm matched, excluded, and override-disabled hosts before saving policy changes.
- Add audit-event and update-job detail modals with copy actions and direct Markdown report links.
- Add safe bulk-action review before update, approval, cancel, autoremove, and facts-refresh operations.
- Add non-mutating backup verification so encrypted `.slubkp` files can be checked before restore.
- Add notification webhook hooks with event-type selection, test delivery, and redacted delivery status.
- Add maintenance-window calendar previews for global and policy no-run windows, allowed slots, overnight windows, and policy filtering.
- Add host health trend snapshots in Observability with 7-day and 30-day windows plus host filtering.

### Changed

- Expand the Computer Use release-smoke checklist to cover the new notification, policy preview, calendar, backup verify, detail modal, bulk review, and health-trend surfaces.
- Centralize authenticated test fixture setup for cleaner backend and UI coverage.

### Fixed

- Fix hidden file input overflow on narrow viewports.
- Make audit-service clock injection deterministic so audit-derived health trend snapshots stay inside release race-test windows.

## [v0.2.8] - 2026-06-20

### Added

- Add kept-back update approval modes so operators can distinguish standard security updates, kept-back security updates, and full upgrade approval paths.
- Add a Computer Use release-smoke checklist for deterministic UI coverage and live disposable-host release validation.

### Changed

- Upgrade the status dashboard and observability flow with a more operator-focused UI, improved filtering, and clearer runtime state.
- Upgrade the Go toolchain to 1.26.4 and refresh compatible Go dependency baselines.
- Upgrade the Docker runtime base image from Alpine 3.23 to Alpine 3.24.
- Reduce GitHub Actions artifact retention to limit storage growth.

## [v0.2.7] - 2026-06-01

### Added

- Add an operator-focused maintenance dashboard triage view with richer fleet filters, host facts, approval queues, action timelines, and pending-update context.
- Add guarded local demo seeding for the variant-C dashboard review flow.

### Changed

- Refresh dashboard and shared page styling across status, admin, setup, login, manage, maintenance, and observability screens for better responsiveness and visual consistency.
- Strengthen PR workflow gates and contributor release-check expectations.
- Upgrade the SQLite runtime dependency to the latest compatible patch baseline.

### Fixed

- Improve dashboard and manage-page accessibility around dynamic status controls, destructive confirmations, and keyboard-visible actions.
- Preserve backup snapshot reliability during backup restore/export handling.
- Upgrade SSH-related Go modules to clear reachable `golang.org/x/crypto` vulnerabilities before release.

## [v0.2.6] - 2026-05-22

### Changed

- Refresh the dashboard, auth, admin, observability, setup, and maintenance screens with a VS Code-inspired dark theme.
- Simplify the update approval confirmation flow so the UI no longer requires redundant confirmation handling.

### Fixed

- Parse apt simulation summary blocks when structured `Inst` lines are unavailable, so pending updates are still discovered reliably.
- Enrich summary-only update discovery with `apt list --upgradable` metadata for source, version, and security classification.
- Preserve architecture-qualified package selectors during update discovery and security-only approval.
- Run the simulated apt listing command without wrapping `LC_ALL` through `sudo`, avoiding `sudo SETENV` failures on non-root SSH sessions.

## [v0.2.5] - 2026-05-21

### Fixed

- Support root SSH sessions on minimal Debian/Proxmox hosts without requiring `sudo` for apt operations or update pre-checks.
- Report missing `sudo` accurately for non-root SSH users instead of mislabeling the apt lock check as missing `fuser`.

## [v0.2.4] - 2026-05-20

### Added

- Add the completed second-pass backend refactor documentation, release smoke notes, and post-refactor stabilization checklist.

### Changed

- Move backend runtime ownership to app-scoped dependencies and internal domain packages for audit, auth, backup, events, jobs, observability, policies, servers, updates, and schema ownership.
- Replace Admin timezone free-text entry with a picker containing the supported IANA and fixed-offset timezone choices.
- Improve dashboard host details with clearer disk free/total capacity reporting and stronger selected-host visibility.

### Fixed

- Keep dashboard live-sync and tag displays stable as text changes.
- Preserve persisted disk-total facts across dashboard summaries.
- Clarify disabled explicit-server policy copy when no matching count is shown.
- Update pre-check documentation to match the stricter v0.2.3 apt lock and APT/DPKG health behavior.

## [v0.2.3] - 2026-05-16

### Changed

- Refresh README demo assets.
- Upgrade the runtime container baseline to Alpine 3.23 and Go 1.26.3.
- Upgrade Go dependencies to the latest compatible patch baselines.

### Fixed

- Prevent password manager autofill from leaking saved credentials into sudo password prompts.
- Restrict generated sudoers helpers for `dpkg` and `fuser` to the intended apt lock inspection commands.
- Avoid database reads while rendering the maintenance page during backup restore flows.
- Scope release workflow package permissions more tightly.
- Prevent release packaging from dereferencing symlinks in Windows zip archives.
- Remove the spoofable apt lock fallback from precheck handling.
- Preserve dashboard action clicks and pending-update drawer scroll position across live refreshes.

## [v0.2.2] - 2026-05-05

### Added

- Add a production manual QA checklist for broad browser validation before and after hotfix releases.

### Fixed

- Keep the status drawer bounded to the viewport and make pending updates scroll inside the drawer, preventing the dashboard behind it from scrolling while reviewing long pending package lists.

## [v0.2.1] - 2026-05-05

### Changed

- Modernize the operations UI with a denser SOC console layout across the dashboard, Manage, Observability, Admin, Login, and Setup pages.
- Refresh frontend styling, navigation, empty states, and runtime metadata presentation for a more consistent Docker-first release experience.
- Pin the release toolchain to Go 1.26.2 so release `govulncheck` uses the patched standard library baseline.
- Upgrade `modernc.org/sqlite` to the current Go 1.26-compatible baseline.

### Fixed

- Return an empty JSON array from `GET /api/servers` on fresh installs so Dashboard and Manage pages no longer show invalid payload errors before the first server is added.
- Run the Docker image with `GIN_MODE=release` to avoid production containers starting with Gin debug logging and route dumps.
- Generate release checksums with option-safe archive globs so the release workflow passes ShellCheck in CI.

## [v0.2.0] - 2026-04-18

### Added

- Add app-wide timezone management with an Admin settings flow that drives scheduled updates and shared timestamp formatting.
- Add richer scheduled update policy controls, including guided blackout window editors, weekday chips, and recent run visibility in Admin.

### Changed

- Localize audit history, observability ranges, maintenance state, and scheduled update timestamps to the configured app timezone.
- Improve scheduled policy editing and blackout handling so local-recurring quiet hours, overnight windows, and accessibility state behave consistently.

### Fixed

- Fix the audit-events handler DB access order so CI Go test jobs no longer hang on the single SQLite connection path.
- Fix Admin timezone save, unresolved local timezone rerendering, and dark theme polish for the policy time input before release.

## [v0.1.9] - 2026-03-22

### Added

- No entries yet.

### Changed

- Refresh the app UI with the new ops noir control-room styling across the main dashboard, Manage, Observability, Admin, Login, and Setup pages.
- Improve layout consistency, hero sections, theme tokens, and responsive presentation across the authenticated and auth/setup surfaces.

### Fixed

- Improve password modal accessibility and submit/cancel handling on the status page.
- Add follow-up accessibility and lint fixes for homepage controls, select labeling, and host key modal content wrapping.

## [v0.1.8] - 2026-03-19

### Added

- No entries yet.

### Changed

- Upgrade release dependencies and container/workflow tooling:
- `golang:1.26.0-alpine` -> `golang:1.26.1-alpine`
- `docker/setup-buildx-action` `v3` -> `v4`
- `docker/login-action` `v3` -> `v4`
- `docker/metadata-action` `v5` -> `v6`
- `docker/build-push-action` `v6` -> `v7`
- `github.com/gin-gonic/gin` `v1.11.0` -> `v1.12.0`
- `golang.org/x/crypto` `v0.48.0` -> `v0.49.0`
- `modernc.org/sqlite` `v1.46.1` -> `v1.47.0`

### Fixed

- Stabilize race-sensitive update tests by making the SSH dial test hook thread-safe and waiting for background update runners before restoring test dialers.

## [v0.1.7] - 2026-02-28

### Added

- Add built-in single-user authentication with first-run setup (`/setup`), login page (`/login`), and SQLite-backed session management.
- Add session-focused frontend auth helper (`static/auth.js`) and authenticated routing flow across UI pages.
- Add strict CSP template guard tests to prevent inline script/style regressions.
- Add encrypted in-app backup/restore for migration and disaster recovery:
  - backup export API and UI workflow
  - backup restore API and UI workflow
  - backup status API for DB/config/known_hosts visibility
- Add dedicated authenticated `/admin` page for sensitive operations.
- Add top-nav `Admin` link across authenticated pages for direct access.

### Changed

- Upgrade baseline modules/tooling for auth/session support and refresh release workflow inputs.
- Harden session handling defaults and security behavior (cookie/session policy updates).
- Migrate UI pages to strict CSP-compatible assets (`static/css/*`, `static/js/*`) and remove inline script/style reliance.
- Update docs (`installation`, `configuration`, `usage`, `security`, `architecture`, `deployment`, `troubleshooting`) to cover auth/session and backup/restore flows.
- Move Metrics API token management from `/manage` to `/admin`.
- Move Backup & Restore operations from `/manage` to `/admin`.
- Keep `/manage` focused on server lifecycle, global key management, and audit history.
- Refresh shared frontend helper usage to reduce duplicate JS utility logic.

### Fixed

- Apply CSP follow-up fixes for manage/login/status assets and related template checks.
- Improve setup/login/manage styling and JS behavior after CSP migration and backup/restore integration.
- Allow same-origin setup/login/logout requests when `Sec-Fetch-Site` is absent but `Origin`/`Referer` host checks pass.
- Handle network exceptions in admin metrics/backup fetch flows with graceful UI fallbacks.
- Clear backup export/restore passphrase inputs in `finally` blocks to avoid leaving secrets in form state.
- Correct backup filename parsing regex to reliably extract and sanitize download names.

## [v0.1.6] - 2026-02-22

### Added

- Add dedicated documentation pages under `docs/` for installation, configuration, usage, deployment, security, troubleshooting, architecture, and contributing.
- Add a usage comparison section covering SimpleLinuxUpdater vs scripts vs Ansible-style automation.

### Changed

- Refresh README quick start to prioritize the official GHCR image and improve binary-release onboarding.
- Refine status page action layout to keep controls compact, stable, and easier to operate during `pending_approval`.
- Improve drawer approval actions with clearer emphasis and dynamic update counts.

### Fixed

- Keep drawer tab positions stable when pending-approval controls appear to avoid accidental misclicks.
- Harden inline `onclick` escaping in status/manage tables for safer server-name handling in HTML attribute context.
- Improve form control accessibility with explicit select focus/hover states and scoped table-button styling.

## [v0.1.5] - 2026-02-21

### Added

- Add CVE-aware pending approval view with structured pending updates sorted security-first.
- Add asynchronous CVE enrichment from package changelogs with per-package states (`pending`, `ready`, `unavailable`, `skipped`).
- Add scoped approval actions for pending updates (`all` and `security-only`).
- Add observability dashboard page (`/observability`) and summary API (`/api/observability/summary`) with 24h/7d/30d windows.
- Add Prometheus-compatible metrics endpoint (`/metrics`) for update success rate, duration, and failure causes.

### Changed

- Align toolchain/dependency baseline with Go `1.26` and updated module dependencies.
- Improve status-page UX for pending approval and log/pending details presentation.
- Track richer update completion metadata for observability and approval scope reporting.

### Fixed

- Fix approval/cancel API semantics to return conflict when server is not in `pending_approval`.
- Harden CVE lookup flow with command timeout, safer command construction, and retry handling for enrichment SSH dial.
- Reduce security-source false positives by replacing broad `-security` substring matching with stricter suite-token matching.
- Improve timeout command handling to avoid lingering goroutine/buffer ownership issues in SSH command execution.

## [v0.1.4] - 2026-02-13

### Changed

- Lock pre-check now falls back to a process-based check (`apt`, `apt-get`, `dpkg`, `unattended-upgrade`) when `fuser` is unavailable.
- Update pre-check documentation to describe fallback behavior and troubleshooting.

### Fixed

- Fix regression where updates were aborted on hosts missing `/usr/bin/fuser` even when no lock contention existed.

## [v0.1.3] - 2026-02-13

### Added

- Add update pre-checks before `apt update` for disk space, apt/dpkg lock contention, and APT package health.
- Add targeted tests for pre-check behavior and early abort on pre-check failure.

### Changed

- Expand passwordless sudo bootstrap rule to include `/usr/bin/dpkg` and `/usr/bin/fuser` for new pre-check commands.
- Improve global SSH key loading resilience with retry/cached fallback behavior when SQLite is temporarily locked.
- Improve status logs UX and cancel behavior.
- Clear and collapse logs on cancel (single + bulk).
- Add fixed-height log panel with live auto-scroll handling.
- Colorize log lines for faster scanning.
- Add per-server log actions: copy and download.
- Refine log readability with subtle spacing and separators.
- Add persistent audit trail with Activity History UI, filtering, and 90-day auto-prune.
- Route audit event filtering tests through the production handler so dynamic WHERE, pagination, and total-count paths are exercised.

### Fixed

- Avoid copying `sync.Once` in test DB state preservation to respect no-copy semantics.
- Use single-quote shell escaping for sudoers `sh -c` command construction.
- Preserve audit metadata context when oversized by returning valid truncated JSON with a `_truncated` marker and warning log.

## [v0.1.2] - 2026-02-10

### Changed

- Release workflow now publishes Windows artifacts as `.zip` while keeping `.tar.gz` for Linux/macOS.
- Clarify that runtime testing is currently performed on Linux amd64.

## [v0.1.1] - 2026-02-10

### Changed

- Bump release metadata and workflow/tooling alignment for Go 1.25 and release automation.

## [v0.1.0] - 2026-02-09

### Added

- Initial web UI for managing Debian-family apt updates over SSH.
- Per-server and global authentication support (password or SSH key).
- Upgrade approval flow, logs, and bulk operations.

### Security

- Encrypted storage for credentials in SQLite with a local config key.
