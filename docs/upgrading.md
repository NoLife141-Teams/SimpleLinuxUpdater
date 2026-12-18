[Documentation map](README.md) | [Deployment](deployment.md) | [Accounts and API](personal-api.md) | [CI](ci-and-release.md)

# Upgrading SimpleLinuxUpdater

Use the image digest recorded in the published release's `publication.json`,
or download the matching versioned binary archive and checksum list.

## From v0.6.0 to v0.6.1

Finish or cancel pending maintenance and verify an encrypted backup. Keep
the v0.6.0 binary and web assets or the previous image digest for rollback.
Use the existing data paths and replace the executable, templates and static
files together. This patch requires no new configuration or schema migration
for v0.6.0 installations.

After restarting, reload open tabs and confirm the version in Status. Check
the next scheduled run, especially in time zones that skip midnight. A
controlled reboot now requires confirmation that the reboot-required marker
cleared. If the marker remains unreadable, review the job log and host state
before deciding whether any further action is needed.

If upgrading from v0.5.8, also follow the migration steps below.

## From v0.5.8 to v0.6.0

Before upgrading, finish or cancel maintenance and verify an encrypted backup
with `known_hosts` included. Preserve the v0.5.8 image digest or binary and use
the matching executable and web assets for each installation. v0.6.0
adds batch tables and a notification-delivery history index to the local
database. An upgraded v0.5.8 installation starts with an empty batch history.

After migrating, reload open tabs and sign in. Verify inventory, SSH trust,
policy settings and **Admin → Notifications → Delivery history**. On a
disposable Server, run a maintenance batch, open its result from the owning
account and confirm its history after an application restart. A batch whose
job was interrupted retains its job link. Review the job result and any APT
reconciliation requirement before deciding on another action. Review and
approve a newly discovered package plan after an interrupted approval.

### Revalidate the primary backup mount

An existing approval from v0.5.8 identified the backup path. v0.6.0 also
requires the identity of the directory on the approved filesystem. Scheduled
backups stay suspended until you validate that destination. Existing archives
remain registered.

1. Confirm the intended primary filesystem is mounted at
   `DEBIAN_UPDATER_BACKUP_DIR` and the configured passphrase file is available
   to the application. If the mount is missing, restore it before proceeding.
2. Open **Admin → Backup & Restore → Automated encrypted backups**. Keep
   **Enable scheduled backups** unchecked while you verify the upgrade. Review
   the retained settings and select **Save and Validate**.
3. Select **Run Control Backup** and wait for a successful result. If the
   request is deferred, wait for the pending attempt to finish. In the archive
   catalog, confirm a new entry shows **Local availability: present** and
   **Latest review: verified**. If the attempt fails, resolve the reported
   problem and verify a successful control backup before enabling the schedule.
4. If scheduled backups were enabled before the upgrade, re-enable
   **Enable scheduled backups**, select **Save and Validate**, and confirm the
   next scheduled attempt is displayed.

### Review unresolved APT incidents

Repair APT requires the current reconciliation job and its recorded SSH
endpoint. The repair connection verifies the SSH host key captured during
mutation. After confirming the original machine through a trusted console,
an administrator can enter an independently verified key fingerprint in the
repair dialog. This confirmation is audited. An unresolved historical incident without a recorded target
blocks package maintenance. In **Admin → Installation Health → APT validation**, review the original job
report and confirm the original machine using a trusted console before running the read-only APT check.
A healthy check records the resolution and permits maintenance on the validated target. If the SSH endpoint
has changed, restore access to the original endpoint and verify it before proceeding.

### Roll back to v0.5.8

For rollback, restore the verified pre-upgrade archive into a separate
v0.5.8 installation as described in [Restore and rollback](#restore-and-rollback).
Keep the candidate volume available for inspection until rollback is verified.

## From v0.5.7

Export and verify a backup, finish or cancel pending maintenance, then replace
the executable and web assets together. v0.5.8 updates the SQLite driver from
v1.61.1 to v1.62.0, `golang.org/x/sys` from v0.49.0 to v0.50.0, and the indirect
`modernc.org/libc` dependency from v1.79.0 to v1.80.1. CI/release actions and
Playwright tooling are also refreshed.

No new application database migration, required environment variable or SSH
helper protocol is introduced relative to v0.5.7. Retain existing data paths;
accounts, sessions, policies, secrets, Package Deferrals and Approval Scope keep
their existing contracts. Reload open browser tabs after deployment. Interrupted
approvals require a fresh update check and renewed approval.

## From v0.5.6

Export and verify a backup, finish or cancel pending maintenance, then replace
the executable and web assets together. v0.5.7 keeps dashboard action controls
stable during live data refreshes. This fixes intermittent clicks on the
selected-host Logs button and preserves keyboard focus and pending-package
search selection while the displayed data changes. Action availability and
labels continue to reflect the latest host state.

No database migration, required environment variable, dependency change or SSH
helper protocol change is introduced relative to v0.5.6. Reload open browser
tabs after deployment to load the updated interface. Interrupted approvals
require a fresh update check and renewed approval.

## From v0.5.5

Export and verify a backup, finish or cancel pending maintenance, then replace
the executable and web assets together. v0.5.6 distinguishes updates explicitly
deferred by Ubuntu phasing from updates classified as requiring a full upgrade.
The pending package list and package details display “Phased rollout · Waiting
for Ubuntu” for phased updates. Run a fresh update check to refresh existing
pending package classifications.

No database migration, required environment variable, dependency change or SSH
helper protocol change is introduced relative to v0.5.5. This release does not
force installation of phased updates. Interrupted approvals require fresh
discovery and approval.

## From v0.5.4

Export and verify a backup, finish or cancel pending maintenance, then replace
the executable and web assets together. v0.5.5 prevents idle automatic backup
polling from briefly taking exclusive maintenance admission. Disabled or
suspended backups, future occurrences and pending retries no longer block
scheduled host updates during that poll. Due backups, interrupted recovery and
temporary archive cleanup retain exclusive maintenance protection, and backup
state is revalidated before any operation.

No database migration, required environment variable, dependency change or SSH
helper protocol change is introduced relative to v0.5.4. Existing notification
selections remain in effect. Review **Admin → Scheduled Runs** for prior
`skipped` outcomes with reason `maintenance`. Those occurrences remain recorded
and are not replayed automatically. Run a manual update check for each host
that needs to catch up, or wait for its next allowed scheduled occurrence.
Interrupted approvals require fresh discovery and approval.

## From v0.5.3

Export and verify a backup, finish or cancel pending maintenance, then replace
the executable and web assets together. v0.5.4 changes operator-page layout and
navigation and updates the SQLite driver from v1.60.1 to v1.61.1 with its
transitive dependencies. `golang.org/x/net` updates from v0.61.0 to v0.62.0.
It introduces no new application database migration,
required environment variable or SSH helper protocol. Accounts, sessions,
policies, secrets, package deferrals and Approval Scope retain their contracts.

On mobile, open **Menu** to switch pages and **Settings** to choose an Admin
section. Status keeps secondary metrics and filters in disclosures; Manage
starts with the directory and places export and bulk tools in disclosures.
Saved section preferences are retained. Use **Expand** to reveal section
content; a collapsed Metrics section now hides its controls correctly.

## From v0.5.2

Export and verify a backup, finish or cancel pending maintenance, then replace
the executable and web assets together using the procedures below. Also account
for the operator-page and SQLite changes above. The available-update interface
introduced in v0.5.3 adds no application database migration, required environment
variable or SSH helper protocol relative to v0.5.2. Accounts, sessions, policies,
secrets and package deferrals retain their contracts. Interrupted approvals
require fresh discovery and approval.

The package drawer now shows 15 packages per page, search and security filters,
with Previous/Next controls above and below package and CVE lists. Details opens
a full-width package inspector with five CVE references per page and one source
proof open at a time. View coverage groups source limitations. Filtering and
pagination do not change Approval Scope. CVE information still covers only
available updates, not the whole installed inventory.

## From v0.5.1

Export and verify a backup, then use the Docker or binary replacement procedure
below. Replace the executable and web assets together. Existing accounts,
sessions, policies, secrets and package deferrals retain their contracts.
v0.5.2 introduces no new database migration, required environment variable or
SSH helper protocol relative to v0.5.1.

CVE information now accompanies only available APT updates on Status and in the
package drawer. Standalone CVE analysis, its ledger and independent remediation
workspaces are retired. Old page links redirect to Status and authenticated
retired APIs return `410 Gone`. Update integrations accordingly. Former
`DEBIAN_UPDATER_VULNERABILITY_SCAN_*`, `DEBIAN_UPDATER_VULNERABILITY_TARGET_*`
and `DEBIAN_UPDATER_SECURITY_INTEL_*` settings no longer start background work.
Normal scheduled APT discovery remains available.

Legacy CVE observations stay stored and backup-compatible but do not feed
current Status counts. Refresh the APT package plan after upgrading. Candidate
correction counts require current, qualified evidence; unavailable CVE data
remains incomplete and does not prevent approval of a known security update.
The update plan does not claim a complete inventory of installed vulnerabilities
or runtime exploitability.

Finish or cancel pending maintenance before stopping the old process. Interrupted
approvals require fresh discovery and approval. Rollback restores the pre-upgrade
backup into a separate old-version installation; do not run the old executable
on the upgraded database.

## From v0.5.0

Also account for the additive remediation-history/risk-review tables and package
evidence introduced in v0.5.1. Those records remain retained in v0.5.5, while the
standalone workflow is retired as described above. The historical
[v0.5.1 qualification record](release-v0.5.1-readiness.md) describes that release's
measured checks and limits; it does not qualify v0.5.5.

## From v0.4.16 or earlier

Also follow the [v0.5.0 compatibility notes](../CHANGELOG.md#v050---2026-10-29)
for account/session migration, policy changes and the protocol 3 managed helper.
The pinned automated old-version qualification below remains based on published
v0.4.16; it is not a separate v0.5.4-to-v0.5.5 migration proof.

## Before changing the application

1. Finish or cancel host maintenance. Record enabled policies, pending approvals,
   timezone, notification destinations and the deployed version/image digest.
   Pause scheduled policies and automatic backups during the change window.
2. In **Admin → Backup & Restore**, export an encrypted `.slubkp` archive with
   `known_hosts` included. Run **Verify** on that downloaded archive while the
   old application is still available. Keep it and its passphrase separately,
   outside the installation and Docker volume. Preserve your environment file
   and any separately managed SSH trust files too.
3. Stop the old application cleanly; allow ongoing backup transfers to finish.
   Keep one process per database. Retain the old binary/image and assets for
   recovery, but keep that installation stopped after migration.

## Docker

For a deployment named `simplelinuxupdater` using the named volume
`debian-updater-data`, first choose the target image by its published digest:

```bash
NEW_IMAGE='ghcr.io/nolife141-teams/simplelinuxupdater@sha256:REPLACE_WITH_TARGET_DIGEST'
docker pull "$NEW_IMAGE"
docker stop --time 60 simplelinuxupdater
docker rename simplelinuxupdater simplelinuxupdater-before-upgrade
docker run -d --name simplelinuxupdater --restart unless-stopped \
  --env-file .env -p 127.0.0.1:8080:8080 \
  -v debian-updater-data:/data "$NEW_IMAGE"
docker logs --tail 50 simplelinuxupdater
```

Carry over your actual port, proxy network, environment and extra mounts. If
using Compose, pin `image:` to the chosen digest, then `docker compose stop`
and `docker compose up -d --no-deps SERVICE`. Keep the same volume mapping.
The image entrypoint retains its existing ownership validation and runs the
application as `app`; do not bypass it during normal startup. Do not restart
the retained old container on the migrated volume.

The Docker smoke gate checks non-root startup and account persistence when
recreating a container with the same named volume. Operational qualification
upgrades a copy of the pinned published image's volume and verifies archive
restoration on both the candidate and the published image in separate volumes
on the private qualification bridge.

## Binary archive

Download the target platform archive and its checksum list from the same
versioned GitHub Release. The example uses v0.6.1 once it is published. For
another published version, set `VERSION` to match its release. On Linux amd64,
run these commands in a new staging directory.

```bash
VERSION='0.6.1'
ARCHIVE="SimpleLinuxUpdater_${VERSION}_linux_amd64.tar.gz"
BASE="https://github.com/NoLife141-Teams/SimpleLinuxUpdater/releases/download/v${VERSION}"
curl --fail --location --output "$ARCHIVE" "$BASE/$ARCHIVE"
curl --fail --location --output checksums.txt "$BASE/checksums.txt"
sha256sum --check --ignore-missing checksums.txt
tar -xzf "$ARCHIVE"
```

Check that the named archive reports `OK`. Obtain the checksum list over the
trusted release channel; it is not a signature. The automated v0.4.16 baseline
additionally pins that list, the archive and `publication.json` by SHA256 in
[release.json](../tools/ci/upgrade/release.json).

Stop your supervisor (`sudo systemctl stop simplelinuxupdater` for the example
unit in [Deployment](deployment.md#binary-deployment)). Replace `webserver`,
`templates/` and `static/` together with those from the extracted directory.
Keep the existing data-directory paths and encryption configuration. Restart
with the same working directory and environment
(`sudo systemctl start simplelinuxupdater` for that unit). Do not copy empty
staging data over the old database or `config.json`. No Go installation is
needed by an operator using the archive.

## Confirm the migrated installation

- `/setup` stays closed. The initial account keeps its ID, username, Argon2id
  password hash and password. When upgrading from v0.4.16 or earlier it becomes
  administrator, and pre-migration browser sessions are invalidated once. Existing
  v0.5.x sessions retain their normal lifecycle across application restarts.
  Named reader/operator/admin accounts,
  optional TOTP MFA and scoped personal API tokens are documented in
  [Accounts and API](personal-api.md); metrics authentication is separate.
- Check inventory, disabled state, tags, SSH password/key markers and host-key
  trust, timezone, daily/weekly policy schedules, notification settings and
  metrics access before re-enabling work. Daily/weekly policies retain their
  cadence and automatic canaries. New deferral and occurrence tables start with
  their additive migration defaults.
- Queued, running and waiting-for-approval jobs are interrupted at startup.
  Interrupted package mutations require APT reconciliation. Old pending approval
  cannot resume: inspect the host, rescan and approve the newly displayed job,
  generation and transaction. Package/deferral/profile drift can require renewed
  approval too. Never reuse an archived approval body.
- The protocol 3 managed helper from v0.5.2 remains compatible. If an older
  helper is installed, update it before protected maintenance. Export the
  current installer using `./webserver helper export --user deployer > install-helper.sh`,
  or `docker run --rm --entrypoint /app/webserver "$NEW_IMAGE" helper export --user deployer > install-helper.sh`.
  Review and transfer the script to the intended target and run it there with
  administrator privileges. See [managed helper installation](usage.md#managed-helper-installation)
  for Check/Enable apt and protocol 3 requirements, including root SSH with
  package deferrals. No helper is installed on the updater host by qualification.

## Restore and rollback

To restore onto the candidate, initialize an isolated candidate installation,
log in as its administrator, verify the old `.slubkp` in Admin and restore it.
On versions with **Restore in isolation**, select this option before applying
the archive. This keeps SSH actions, automatic host facts, scheduled runs
and notification delivery paused while you review the restored installation.
Restoration replaces inventory/persistence and re-encrypts archived secrets with
the destination installation's encryption key. Sign in with the archived account.
Browser sessions and personal API credentials are invalidated; archived recovery
codes and pending MFA enrollment are discarded. Observe the
[authenticator restore rules](personal-api.md) before retrying an enabled factor.
Revalidate local automated-backup destinations and secret files before enabling
scheduled exports, and review notifications, SSH trust and metrics credentials.
Legacy v0.4.16 archives have no automated-backup configuration: automation stays
disabled and unvalidated. Existing candidate restore tests cover suspension of
archived enabled automation.

Sign in again after restore and open **Admin → Installation Health** to confirm
that restore isolation is active. It persists locally across restarts and
subsequent restores. After reviewing SSH trust, scheduled policies and notification
destinations, select **Resume External Work**, confirm with `RESUME` and
reauthenticate. Scheduling resumes at the next minute with a rebased watermark.
Restoring an archive from another installation key or restoring inventory into
an installation with an empty inventory activates isolation automatically.
Under **APT checks after restore**, a recently reauthenticated
administrator can select one restored Server and check its package state over
trusted SSH. The check inspects locks, dpkg state and APT dependencies in
simulation mode. The SSH account needs access to the extended APT lock probe.
A successful check is valid for 15 minutes before resumption.
Only checked Servers with an accepted result can start manual, scheduled or
batch operations that change packages. Select a blocked Server to check again
after work has resumed. A different SSH endpoint or key requires a new check.
An existing APT reconciliation incident still requires explicit repair.
Scheduled work that became due while isolated, including waves of an accepted
rollout, is skipped. Future waves still depend on their preceding batches.
Queued notifications undergo normal eligibility checks before sending.

When restoring on the running installation, the app keeps live APT
reconciliation for inventory identities and SSH endpoints that also exist in
the archive. The original job and failed attempts for the unresolved incident
remain available after restart. An archive that
would replace an affected identity, change its SSH endpoint, or contradict its
open evidence is rejected before files are replaced. A later successful
explicit repair with recorded SSH host-key proof can settle the corresponding
archived incident. Restore does not contact the remote package manager.
A separate recovery installation can only recover incidents recorded in the
archive. Verify remote package state before resuming maintenance if the archive
predates an interruption.

Rollback means restoring the **pre-upgrade archive** into a separate installation
of the recorded old version, with its matching assets, a new data directory or
Docker volume, and a restricted listener. Initialize that installation, verify
and restore the pre-upgrade archive there, then check login/data before moving
traffic. Keep the candidate stopped while changing traffic. Do not start an old
binary/container on a migrated database: downgrade compatibility is not asserted.
Do not restore a candidate-exported archive into an old version without an
explicit compatibility guarantee. Keep both recovery installations isolated
from target hosts until policy and credential review is complete.

## Reproduce qualification

The [SSH/APT qualification](../tools/ci/ssh-apt/) exports real encrypted archives
on an isolated Docker installation. It interrupts a batch during package
mutation, rejects an archive with a reused inventory name, restores an archive
from before the incident, and checks the exact block and report after restart.
It also restores the pre-incident and pre-repair archives in succession after
a verified repair and checks that the upgrade was attempted exactly once. The
report omits archive credentials and checks that the temporary resources are
removed.

### Qualify a Docker volume upgrade and VM reboot

Run on a Linux amd64 runner with Git, Docker using the local UNIX socket,
Python 3.12+ and curl. Use a checked-out candidate commit. The tracked contents of
that commit become the image build context.

```bash
python3 tools/ci/upgrade/operational.py \
  --candidate-source "$PWD" --candidate-sha "$(git rev-parse HEAD)" \
  --output "$(mktemp -d)"
```

The script seeds the published image pinned in
[`operational-release.json`](../tools/ci/upgrade/operational-release.json),
copies its stopped volume, upgrades the copy and restores an encrypted archive
into a third volume on the candidate. A fourth volume starts with the pinned
published image and restores the same pre-upgrade archive to qualify rollback.
Both restores invalidate the temporary administrator's session and verify the
archived account, inventory, policies and SSH host-key trust across a restart.
Application containers share a private internal Docker bridge and use generated
fixture hosts and disabled policies. On the migrated volume, a batch targeting
a disabled fixture is refused and survives a restart.
The scenario enables a loopback-only probe, verifies account isolation and a
single admitted retry under concurrent submissions and replay, then abruptly
stops the candidate while its job waits for SSH negotiation. After restart,
it verifies the same job and its interrupted outcome. The probe holds the TCP
connection without proceeding with SSH. A stopped, labeled volume receives
two undelivered notification fixtures through the pinned Python image. One
retains an earlier approval admission linked to the now-interrupted job. The
candidate then exports a new archive containing those deliveries and batches.
A fresh candidate volume restores that archive and retains the owner, exact
job, retry lineage, and account isolation across restart. Replaying the accepted
retry returns its existing attempt, and a distinct request for that retry causes
no new admission or SSH contact.

In-place restore preserves a delivery that the source completed after export,
so the source loopback receiver counts one request. An independently restored
archive contains only the evidence saved at export and processes its own
eligible pending delivery. Both restored installations record the obsolete
approval as skipped before delivery. The scenario makes each fixture due at its
checkpoint, and the application's worker records the result. Disposable receivers
count requests without retaining their contents.

The VM runs the same candidate binary in a container with only loopback. The
guest image is verified by SHA-256 before boot.

The CI and release gate retain `report.json` and `vm-report.json`. The reports
record the candidate commit, image identifiers, outcomes and cleanup. The
`docker_upgrade` result records the copied-volume migration and the separate
candidate archive restore. `docker_rollback` records the restore to the
published image. `maintenance_batches` records history, account isolation,
retry admission and interrupted-job recovery. `candidate_backup_restore`
records the new archive, restored history and retry admission, live delivery
continuity, and obsolete approval suppression. Cleanup verifies removal of
labeled containers, volumes, and the private network. Missing
runner prerequisites are reported as `not_executed` and return a nonzero exit
code. Update the published image pin after each release. The v0.4.16 migration
qualification below covers the older schema and authentication transition.

### Qualify migration from v0.4.16

From a candidate checkout, build a fresh Linux amd64 executable (CI does this),
then run with Python 3.12+ and Docker on Linux:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o /tmp/slu-upgrade-candidate .
python3 tools/ci/upgrade/negative_control.py \
  --candidate /tmp/slu-upgrade-candidate --candidate-sha "$(git rev-parse HEAD)" \
  --output /tmp/slu-upgrade-negative
python3 tools/ci/upgrade/run.py \
  --candidate /tmp/slu-upgrade-candidate --candidate-sha "$(git rev-parse HEAD)" \
  --output /tmp/slu-upgrade-positive
```

A supplied static Linux amd64 executable can replace the build command; the harness itself needs
no Go. Record the exact source SHA used to build it. `--release-cache DIR` is an
optional untrusted cache: all three release files are still verified. No cache
or private historical campaign directory is required. `--source-root DIR`
selects the candidate checkout's tracked assets when using trusted helpers from
another directory, as the release workflow does.

The official old archive is unchanged. Both real executables use a disposable
installation, a real login, encrypted synthetic SSH password, SSH trust, disabled
Server and disabled daily/weekly policies in Europe/Paris. Offline SQL adds
pre-crash jobs in queued/running/waiting approval, one interrupted APT mutation,
one terminal job, and a linked Scheduled Run. The old archive is exported before
those synthetic crash rows are added; restart recovery checks them separately
on the migrated database. This fixture does not claim a
real SSH/APT execution. Migration, API projections, startup recovery, old archive
export/restore and second-start session continuity are real production behavior.

The negative control deletes only disposable legacy inventory immediately before
candidate startup. The harness must exit 1 at the inventory-conservation assertion;
its wrapper exits 0 only after confirming that specific failure, later `not-run`
steps and successful cleanup. It never patches the production binary or enables
a production bypass. The following positive run must exit 0 independently.

Candidates use `CGO_ENABLED=0`, matching release archives and avoiding a dependency
on the runner's libc in the pinned Debian runtime.

The pinned Python runtime has `--network none`, only loopback, dropped
capabilities, no Docker socket and a read-only mount of owned executables/assets.
The application environment is constructed from an allowlist. An owned loopback
SSH sentinel must receive zero connections; assertions also forbid new
maintenance jobs/audits and active Scheduled Runs. No host maintenance, DNS,
provider call or real inventory is used. The old release's workers are confined
by the same network namespace even where newer environment toggles do not exist.

Only `report.json` is published. It records release/source/binary and harness
hashes, individual passed/failed/not-run steps, real container/global exits,
negative-control provenance and cleanup. Interrupted starts without an observable
scenario report are explicitly marked `not-observed`, rather than falsely `not-run`. Logs, raw DB/config, ciphertext,
passwords, cookies, keys, backup passphrases and archives stay private and are
deleted. Startup/shutdown and container execution have deadlines. The negative-control
wrapper forwards cancellation to the runner and waits for its bounded cleanup;
a timeout cannot count as the expected diagnostic failure. Signals trigger
owned-process shutdown, label-checked container cleanup and independent temporary
file cleanup. CI bounds the whole job to 15 minutes and retains just the two
redacted reports for one day. This qualifies Linux amd64 persistence from
v0.4.16; multiarch image startup and SSH/APT behavior retain their separate gates.
