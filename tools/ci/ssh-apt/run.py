#!/usr/bin/env python3
"""Real API/SSH/APT qualification. Never accepts existing targets or inventories."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from datetime import datetime
import hashlib
import http.client
import http.cookiejar
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import sqlite3
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
IMAGES = json.loads((HERE / "images.json").read_text())
LABEL = "io.simplelinuxupdater.ssh-apt-owner"
DOCKER = ["docker", "--host=unix:///var/run/docker.sock"]
PACKAGE = "slu-ci-fixture"
TERMINAL = {"succeeded", "failed", "cancelled", "interrupted"}
APT_EVENT = "apt.reconciliation.required"
RESTORE_CRASH = "restore-crash-after-sqlite-replacement"
RESTORE_ISOLATION = "isolated-restore"
RESTORE_APT_VALIDATION = "cold-restore-apt-validation"
BACKUP_STORAGE_OUTAGE = "backup-storage-outage"
SCENARIOS = ("root-upgrade", "operator-upgrade", "misconfigured-helper", "apt-lock",
             "plan-drift-and-obsolete-approval", "ssh-disconnect-during-mutation-and-repair",
             "batch-app-interruption-during-mutation-and-repair", "changed-host-key",
             RESTORE_CRASH, RESTORE_ISOLATION, BACKUP_STORAGE_OUTAGE, RESTORE_APT_VALIDATION,
             "systemd-active", "controlled-reboot", "official-provenance")


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def until(predicate, message, seconds=30):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = predicate()
        if result:
            return result
        time.sleep(.1)
    raise AssertionError(message)


def qualification_overlay(work):
    """Instrument only the disposable binary built by this qualification."""
    replacements = {}

    def instrument(relative, edits):
        original = REPO / relative
        source = original.read_text()
        for anchor, replacement in edits:
            require(source.count(anchor) == 1, "qualification checkpoint moved in " + relative)
            source = source.replace(anchor, replacement)
        copy = work / original.name
        copy.write_text(source)
        replacements[str(original)] = str(copy)

    # This marker can only be reached after applying the staged database and
    # removing SQLite sidecars, before host keys, handoff or runtime reload.
    anchor = '\tif replacesKnownHosts {\n\t\tif err := fs.writeAtomicFileFromPath'
    instrument("internal/backup/file_restore.go", [
        ('\n\t"strings"\n', '\n\t"strings"\n\t"time"\n'),
        (anchor, """\
\tif os.Remove("/work/arm-restore-crash") == nil {
\t\tif err := os.WriteFile("/work/restore-db-replaced", nil, 0600); err != nil {
\t\t\treturn rollback(err)
\t\t}
\t\tfor {
\t\t\ttime.Sleep(time.Second)
\t\t}
\t}
""" + anchor),
    ])
    anchor = '\tif stagedHosts != nil {\n\t\tif stagedHosts.Exists {'
    instrument("internal/backup/offline_recovery.go", [
        ('\n\t"strings"\n', '\n\t"strings"\n\t"time"\n'),
        (anchor, """\
\tif os.Remove("/work/arm-offline-recovery-crash") == nil {
\t\tif err := os.WriteFile("/work/offline-recovery-db-installed", nil, 0600); err != nil {
\t\t\treturn fail
\t\t}
\t\tfor {
\t\t\ttime.Sleep(time.Second)
\t\t}
\t}
""" + anchor),
    ])

    # Refresh the proof after condition reconciliation and outbox draining.
    # Record which destination was eligible, since an idle worker alone cannot
    # establish that the restored configuration still allows this delivery.
    anchor = '\t\tif evaluate && s.conditionMonitoringStarted() {\n\t\t\tif conditionTicker == nil {'
    failure = '\t\t\t\ts.deps.Logf("notification condition reconciliation failed: %v", err)\n\t\t\t}'
    finish = '\n\t\tif active == (outboxDeliveries{}) {\n\t\t\tif cycleOK {'
    instrument("internal/notifications/outbox_worker.go", [
        ('\n\t"context"\n', '\n\t"context"\n\t"os"\n'),
        ('\t\tif s.restoreDeliveryBlocked() {\n',
         '\t\tif s.restoreDeliveryBlocked() {\n'
         '\t\t\tif _, err := os.Stat("/work/observe-notifications"); err == nil {\n'
         '\t\t\t\t_ = os.WriteFile("/work/notification-restore-paused", nil, 0600)\n\t\t\t}\n'),
        (anchor, '\t\tqualificationReconciled := false\n' + anchor),
        (failure, failure + ' else {\n\t\t\t\tqualificationReconciled = true\n\t\t\t}'),
        (finish, """
\t\tif qualificationReconciled && cycleOK && active == (outboxDeliveries{}) {
\t\t\tif _, err := os.Stat("/work/observe-notifications"); err == nil {
\t\t\t\tfingerprint := ""
\t\t\t\tif settings, err := s.currentSettings(); err == nil && destinationEnabled(settings, DestinationWebhook) &&
\t\t\t\t\teventEnabled(settings.EventTypes, EventAPTReconciliationRequired) {
\t\t\t\t\tfingerprint = destinationConfigFingerprint(settings, DestinationWebhook)
\t\t\t\t}
\t\t\t\tconst marker = "/work/notification-poll-complete"
\t\t\t\tif err := os.WriteFile(marker+".tmp", []byte(fingerprint), 0600); err == nil {
\t\t\t\t\t_ = os.Rename(marker+".tmp", marker)
\t\t\t\t}
\t\t\t}
\t\t}
""" + finish),
    ])
    # Keep native destination payloads and queue identities, but route them to
    # the same private receiver as Webhook in this disposable qualification.
    encode_body = '\tencoded, err := json.Marshal(body)'
    instrument("internal/notifications/integrations.go", [
        (encode_body, """\
\tif destination == DestinationDiscord || destination == DestinationTelegram {
\t\tendpoint = strings.TrimRight(settings.WebhookURL, "/") + "/" + destination
\t}
""" + encode_body),
    ])
    instrument("backup_archive_observation.go", [
        ("const backupArchiveObservationInterval = 5 * time.Minute", "const backupArchiveObservationInterval = time.Second"),
    ])
    # Wake the real worker early only while the outage control is armed.
    retry_marker = "/work/arm-primary-control-retry"
    instrument("backup_automation.go", [
        ("s.RetryAt = backupStamp(now.Add(backupRetryDelay))", f"""\
delay := backupRetryDelay
		if _, err := os.Stat("{retry_marker}"); err == nil {{
			delay = time.Second
		}}
		s.RetryAt = backupStamp(now.Add(delay))"""),
        ("defer ticker.Stop()\n\t\tfor {", f"""\
defer ticker.Stop()
		qualificationTicker := time.NewTicker(500 * time.Millisecond)
		defer qualificationTicker.Stop()
		for {{"""),
        ("case <-ticker.C:\n\t\t\t}", f"""\
case <-ticker.C:
			case <-qualificationTicker.C:
				for {{
					if _, err := os.Stat("{retry_marker}"); err == nil {{
						break
					}}
					select {{
					case <-ctx.Done():
						return
					case <-ticker.C:
					case <-qualificationTicker.C:
						continue
					}}
					break
				}}
			}}"""),
    ])
    instrument("backup_storage_health.go", [
        ("backupStorageAlertAfter  = 30 * time.Minute", "backupStorageAlertAfter  = 10 * time.Second"),
    ])
    instrument("backup_secondary.go", [
        ("backupSecondaryRetryBase     = time.Minute", "backupSecondaryRetryBase     = 2 * time.Second"),
    ])
    anchor = "\treader := secondaryArchiveReader{ctx: ctx, src: source}"
    instrument("backup_secondary_worker.go", [
        ("backupSecondaryPollInterval = 30 * time.Second", "backupSecondaryPollInterval = 500 * time.Millisecond"),
        (anchor, """\
\tif os.Remove("/work/arm-secondary-copy-crash") == nil {
\t\tif _, err := io.CopyN(destination, source, 32); err != nil {
\t\t\treturn err
\t\t}
\t\tif err := os.WriteFile("/work/secondary-copy-interrupted", nil, 0600); err != nil {
\t\t\treturn err
\t\t}
\t\tfor {
\t\t\ttime.Sleep(time.Second)
\t\t}
\t}
""" + anchor),
    ])
    overlay = work / "qualification-overlay.json"
    overlay.write_text(json.dumps({"Replace": replacements}))
    return overlay


def command(args, *, timeout=60, data=None, env=None, cwd=None):
    result = subprocess.run(args, input=data, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            timeout=timeout, env=env, cwd=cwd)
    if result.returncode:
        raise RuntimeError(f"{args[0]} failed ({result.returncode}): {result.stdout.decode(errors='replace')[-5000:]}")
    return result.stdout.decode()


def loopback_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def validate_local_endpoint(host, port):
    require(host == "127.0.0.1" and isinstance(port, int) and 1024 <= port <= 65535,
            "fixture endpoints must be allocated loopback ports")


def app_environment(work, port):
    # Construct from an allowlist: never inherit deployment paths, master keys,
    # global SSH credentials, notification settings, proxy settings or .env data.
    validate_local_endpoint("127.0.0.1", port)
    return {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": str(work), "TMPDIR": str(work), "GIN_MODE": "release", "TZ": "UTC",
        "DEBIAN_UPDATER_LISTEN_ADDR": f"127.0.0.1:{port}",
        "DEBIAN_UPDATER_DB_PATH": str(work / "servers.db"),
        "DEBIAN_UPDATER_KNOWN_HOSTS": str(work / "known_hosts"),
        "DEBIAN_UPDATER_RETRY_MAX_ATTEMPTS": "3",
        "DEBIAN_UPDATER_RETRY_BASE_DELAY_MS": "100",
        "DEBIAN_UPDATER_RETRY_MAX_DELAY_MS": "200",
        "DEBIAN_UPDATER_RETRY_JITTER_PCT": "0",
        "DEBIAN_UPDATER_SSH_COMMAND_TIMEOUT_SECONDS": "30",
        "DEBIAN_UPDATER_POSTCHECK_BLOCK_ON_FAILED_UNITS": "false",
        "DEBIAN_UPDATER_VULNERABILITY_SCAN_ENABLED": "false",
    }


def copy_assets(work):
    """Copy tracked public assets only, never local prototypes or runtime files."""
    files = command(["git", "-C", str(REPO), "ls-files", "-z", "--", "templates/", "static/"]).split("\0")
    for relative in filter(None, files):
        require(relative.startswith(("templates/", "static/")) and ".." not in Path(relative).parts, "invalid asset path")
        destination = work / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO / relative, destination)


def wait_for_app(api, *, check_running=None, path="/api/auth/status"):
    """Wait within the startup budget, including transient startup maintenance."""
    deadline = time.monotonic() + 30
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("application startup was not ready within 30 seconds")
        if check_running is not None:
            check_running(remaining)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("application startup was not ready within 30 seconds")
        try:
            api.request("GET", path, timeout=min(20, remaining))
        except OSError:
            pass
        except AssertionError as error:
            # API.request emits this prefix from the actual HTTP status, not
            # response-body text. Permanent HTTP errors and unrelated assertions
            # remain fatal; only startup maintenance is retried.
            if not str(error).startswith(f"GET {path}: HTTP 503:"):
                raise
        else:
            if time.monotonic() >= deadline:
                raise TimeoutError("application startup exceeded 30 seconds")
            return
        time.sleep(min(.1, max(0, deadline - time.monotonic())))



class API:
    def __init__(self, port, *, include_error_body=True):
        validate_local_endpoint("127.0.0.1", port)
        self.base = f"http://127.0.0.1:{port}"
        self.include_error_body = include_error_body
        self.client = urllib.request.build_opener(urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def request(self, method, path, data=None, *, allowed=(200,), raw=None, content_type=None, timeout=20, binary=False):
        require(path.startswith("/api/") and not path.startswith("//"), "invalid fixture API path")
        body = raw if raw is not None else (json.dumps(data).encode() if data is not None else None)
        request = urllib.request.Request(self.base + path, data=body, method=method,
            headers={"Origin": self.base, "Content-Type": content_type or "application/json"})
        try:
            response = self.client.open(request, timeout=timeout)
        except urllib.error.HTTPError as error:
            response = error
        if response.code not in allowed and not self.include_error_body:
            response.close()
            raise AssertionError(f"{method} {path}: HTTP {response.code}: response body omitted")
        if binary and response.code in allowed:
            with response:
                return response.read(16 * 1024 * 1024 + 1)
        try:
            result = json.loads(response.read())
            require(response.code in allowed, f"{method} {path}: HTTP {response.code}: {result}")
        finally:
            response.close()
        return result

    def upload_key(self, name, key):
        boundary = "slu-" + uuid.uuid4().hex
        body = (f'--{boundary}\r\nContent-Disposition: form-data; name="key"; filename="fixture.key"\r\n'
                'Content-Type: application/octet-stream\r\n\r\n').encode() + key + f"\r\n--{boundary}--\r\n".encode()
        return self.request("POST", f"/api/servers/{name}/key", raw=body,
                            content_type=f"multipart/form-data; boundary={boundary}")

    def server(self, name):
        return next(s for s in self.request("GET", "/api/servers") if s["name"] == name)

    def backup_archive(self, operation, archive, passphrase, *, allowed=(200,), timeout=20, isolate=False):
        require(operation in ("verify", "restore"), "invalid fixture archive operation")
        boundary = "slu-" + uuid.uuid4().hex
        body = (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="fixture.slubkp"\r\n'
                'Content-Type: application/octet-stream\r\n\r\n').encode() + archive
        body += (f'\r\n--{boundary}\r\nContent-Disposition: form-data; name="passphrase"\r\n\r\n'
                 f'{passphrase}\r\n').encode()
        if isolate:
            body += (f'--{boundary}\r\nContent-Disposition: form-data; name="isolate"\r\n\r\ntrue\r\n').encode()
        body += f'--{boundary}--\r\n'.encode()
        return self.request("POST", "/api/backup/" + operation, raw=body,
                            content_type=f"multipart/form-data; boundary={boundary}", allowed=allowed, timeout=timeout)

    def job(self, job_id):
        return self.request("GET", f"/api/jobs/{job_id}")["job"]

    def wait_job(self, job_id, predicate, *, seconds=90):
        end = time.monotonic() + seconds
        observations = []
        while time.monotonic() < end:
            job = self.job(job_id)
            state = (job["status"], job["phase"])
            if not observations or observations[-1] != state:
                observations.append(state)
            if predicate(job):
                return job, observations
            if job["status"] in TERMINAL:
                detail = f": {job}" if self.include_error_body else ""
                raise AssertionError("job terminated before expected state" + detail)
            time.sleep(.15)
        detail = f": {self.job(job_id)}" if self.include_error_body else ""
        raise AssertionError("job timeout" + detail)


class Harness:
    def __init__(self, distro, output):
        require(distro in IMAGES, "unsupported fixture distribution")
        self.distro = distro
        self.started = time.monotonic()
        self.output = output
        self.owner = uuid.uuid4().hex
        self.name = "slu-ssh-apt-" + self.owner
        self.app_name = self.name + "-app"
        self.network = self.name + "-net"
        self.image = self.name + ":target"
        self.container = None
        self.work = Path(tempfile.mkdtemp(prefix=self.name + "-"))
        self.secondary_work = None
        self.password = secrets.token_urlsafe(24) + "!Aa7"
        # The primary credential is always masked; this list holds extra secrets.
        self.redactions = []
        self.records = []
        self.transitions = {}
        self.cleanup_errors = []

    def docker(self, *args, **kwargs):
        return command([*DOCKER, *args], **kwargs)

    def owned(self, kind, name):
        template = '{{index .Config.Labels "' + LABEL + '"}}' if kind in ("container", "image") else '{{index .Labels "' + LABEL + '"}}'
        return self.docker(kind, "inspect", "--format", template, name).strip() == self.owner

    def target(self, *args, data=None, timeout=60):
        require(self.container is not None and self.owned("container", self.container), "target ownership mismatch")
        token = self.docker("exec", self.container, "cat", "/run/slu-fixture-owner").strip()
        require(token == self.owner, "target marker mismatch")
        return self.docker("exec", "-i", self.container, *args, data=data, timeout=timeout)

    def fixture(self, operation, *args):
        require(operation in ("reset", "publish", "drop-ssh", "track-apt"), "invalid fixture operation")
        return self.target("python3", "/usr/local/lib/slu-target.py", operation, *args)

    def version(self):
        return self.target("dpkg-query", "-W", "-f=${Version}", PACKAGE).strip()

    def wait_file(self, path, seconds=20):
        require(path in ("/run/slu-mutation-started", "/run/slu-lock-held"), "invalid fixture marker")
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            found = self.target("sh", "-c", f"test ! -f {path} || printf ready").strip()
            if found == "ready": return
            time.sleep(.1)
        raise AssertionError("fixture marker timed out: " + path)

    def start(self, binary):
        self.docker("build", "--build-arg", "BASE_IMAGE=" + IMAGES[self.distro],
            "--label", LABEL + "=" + self.owner, "-f", str(HERE / "target.Dockerfile"),
            "-t", self.image, str(HERE), timeout=600)
        # Docker internal networks do not publish ports on recent engines. A dedicated
        # bridge without outbound masquerading preserves loopback publication.
        self.docker("network", "create", "--opt", "com.docker.network.bridge.enable_ip_masquerade=false", "--label", LABEL + "=" + self.owner, self.network)
        self.container = self.docker("run", "-d", "--name", self.name, "--network", self.network,
            "--label", LABEL + "=" + self.owner, "--env", "SLU_FIXTURE_OWNER=" + self.owner,
            # Older fuser versions report unreadable operator process descriptors
            # unless root can inspect them. Keep this inside the target's PID namespace.
            "--cap-add=SYS_PTRACE",
            "--pids-limit", "256", "--memory", "768m", self.image).strip()
        self.ssh_host, self.ssh_port = self.name, 22
        end = time.monotonic() + 30
        while time.monotonic() < end:
            try:
                self.target("true")
                break
            except (RuntimeError, AssertionError): time.sleep(.2)
        self.target("chpasswd", data=f"root:{self.password}\noperator:{self.password}\n".encode())
        self.target("python3", "-c", "import socket,time; end=time.monotonic()+30\nwhile time.monotonic()<end:\n try:\n  s=socket.create_connection(('127.0.0.1',22),1); b=s.recv(128); s.close()\n  if b.startswith(b'SSH-'): break\n except OSError: pass\n time.sleep(.1)\nelse: raise SystemExit('SSH not ready')")
        command(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.work / "client")])
        key = (self.work / "client").read_bytes()
        self.redactions.append(key.decode())
        self.target("mkdir", "-p", "/root/.ssh")
        self.target("sh", "-c", "cat > /root/.ssh/authorized_keys; chmod 600 /root/.ssh/authorized_keys",
                    data=(self.work / "client.pub").read_bytes())
        (self.work / "known_hosts").touch(mode=0o600)
        # Copy only source-controlled public assets, excluding local prototypes or
        # data. The app has no host /data, legacy inventory, SSH agent or home mount.
        copy_assets(self.work)
        env_args = []
        container_env = app_environment(Path("/work"), 8080)
        container_env["DEBIAN_UPDATER_LISTEN_ADDR"] = ":8080"
        container_env["DEBIAN_UPDATER_HOST_FACTS_AUTO_REFRESH_ENABLED"] = "true"
        container_env["TMPDIR"] = "/restore-temp"
        archive_mount = self.work / "archive-mount-probe"
        (archive_mount / "archives").mkdir(parents=True, mode=0o700)
        # The generated archives contain only disposable fixture data. A public
        # test value lets us exercise the required private passphrase file.
        passphrase_file = archive_mount / "passphrase"
        passphrase_file.touch(mode=0o600, exist_ok=False)
        passphrase_file.write_text("slu-public-backup-qualification-fixture", encoding="utf-8")
        container_env["DEBIAN_UPDATER_BACKUP_DIR"] = "/fixture-backups/archives"
        container_env["DEBIAN_UPDATER_BACKUP_PASSPHRASE_FILE"] = "/fixture-backups/passphrase"
        primary_device = self.work.stat().st_dev
        secondary_parent = next((path for path in (Path("/dev/shm"), Path("/tmp"), Path("/var/tmp"))
                                 if path.is_dir() and path.stat().st_dev != primary_device and os.access(path, os.W_OK)), None)
        require(secondary_parent is not None, "secondary archive fixture requires a separate writable filesystem")
        self.secondary_work = Path(tempfile.mkdtemp(prefix=self.name + "-secondary-", dir=secondary_parent))
        (self.secondary_work / "archives").mkdir(mode=0o700)
        container_env["DEBIAN_UPDATER_BACKUP_SECONDARY_DIR"] = "/fixture-secondary/archives"
        for key, value in container_env.items():
            env_args.extend(["--env", key + "=" + value])
        self.docker("run", "-d", "--name", self.app_name, "--network", self.network,
            "--label", LABEL + "=" + self.owner, "--user", f"{os.getuid()}:{os.getgid()}",
            "--pids-limit", "256", "--memory", "512m", "-p", "127.0.0.1::8080",
            "--tmpfs", "/restore-temp:rw,nosuid,nodev,size=32m,mode=1777",
            "--mount", f"type=bind,src={archive_mount},dst=/fixture-backups",
            "--mount", f"type=bind,src={self.secondary_work},dst=/fixture-secondary",
            "--mount", f"type=bind,src={self.work},dst=/work", "--workdir", "/work",
            "--entrypoint", "/work/webserver", *env_args, self.image)
        self.connect_app()
        self.api.request("POST", "/api/auth/setup", {"username": "fixture-admin", "password": self.password})
        self.identity = self.api.request("GET", "/api/auth/identity")["account"]
        require(self.identity["id"] == 1 and self.identity["username"] == "fixture-admin"
                and self.identity["role"] == "admin" and not self.identity["disabled"],
                "fixture setup did not establish the expected stable administrator")
        require(self.api.request("GET", "/api/servers") == [], "fresh application unexpectedly contains inventory")
        self.bootstrap_versions = self.target("dpkg-query", "-W", "-f=${binary:Package}=${Version}\n", "apt", "dpkg", "openssh-server", "sudo", "curl").splitlines()
        self.original_fingerprint = self.trust()
        self.api.request("PUT", "/api/postcheck-profiles", {"revision": 0, "profiles": [{
            "id": "fixture", "name": "Real fixture HTTP health", "target_servers": [], "target_tags": ["fixture"],
            "checks": [{"id": "health", "name": "Fixture responds", "kind": "http_status", "url": "http://localhost:18080/version",
                "expected_status": 200, "timeout_seconds": 3, "interval_seconds": 1, "mode": "blocking"}]}]})

    def connect_app(self, *, recovering=False, include_error_body=True):
        require(self.owned("container", self.app_name), "application ownership mismatch")
        host, port = self.docker("port", self.app_name, "8080/tcp").strip().rsplit(":", 1)
        validate_local_endpoint(host, int(port))
        self.api = API(int(port), include_error_body=include_error_body)
        self.wait_for_app(path="/api/maintenance" if recovering else "/api/auth/status")

    def wait_for_app(self, *, path="/api/auth/status"):
        def check_running(remaining):
            require(self.docker("inspect", "--format", "{{.State.Running}}", self.app_name,
                                timeout=min(20, remaining)).strip() == "true",
                    "isolated application exited before readiness")
        wait_for_app(self.api, check_running=check_running, path=path)

    def trust(self):
        require(self.ssh_host == self.name and self.ssh_port == 22 and self.owned("container", self.container), "invalid owned SSH target")
        target = {"host": self.ssh_host, "port": self.ssh_port}
        scan = self.api.request("POST", "/api/hostkeys/scan", target)
        key_files = {"ssh-ed25519": "ed25519", "ssh-rsa": "rsa", "ecdsa-sha2-nistp256": "ecdsa"}
        require(scan["algorithm"] in key_files, "unexpected fixture host key algorithm")
        public_path = "/etc/ssh/ssh_host_" + key_files[scan["algorithm"]] + "_key.pub"
        public = self.target("cat", public_path).split()[:2]
        require(scan["known_hosts_line"].split()[1:3] == public, "API scanned a key other than the owned fixture")
        fingerprint = self.target("ssh-keygen", "-E", "sha256", "-lf", public_path).split()[1]
        require(scan["fingerprint_sha256"] == fingerprint, "host key fingerprint mismatch")
        self.api.request("POST", "/api/hostkeys/trust", {**target, "fingerprint_sha256": scan["fingerprint_sha256"]})
        return scan["fingerprint_sha256"]

    def add_server(self, name, user="root"):
        require(self.ssh_host == self.name and self.ssh_port == 22 and self.owned("container", self.container), "invalid owned SSH target")
        # Inventory deliberately forbids duplicate endpoints, even for distinct
        # accounts. Retire each completed fixture entry before the next scenario.
        for previous in self.api.request("GET", "/api/servers"):
            require(previous["host"] == self.ssh_host and previous["port"] == 22, "unexpected inventory in isolated app")
            end = time.monotonic() + 5
            while True:
                try:
                    self.api.request("DELETE", "/api/servers/" + previous["name"])
                    break
                except AssertionError as error:
                    if "HTTP 409" not in str(error) or time.monotonic() >= end: raise
                    time.sleep(.1)
        self.api.request("POST", "/api/servers", {"name": name, "host": self.ssh_host, "port": self.ssh_port,
            "user": user, "pass": self.password, "tags": ["fixture"]}, allowed=(201,))
        if user == "root": self.api.upload_key(name, (self.work / "client").read_bytes())

    def start_update(self, name, job_id=None):
        if job_id is None:
            job_id = self.api.request("POST", "/api/update/" + name)["job_id"]
        job, transitions = self.api.wait_job(job_id, lambda j: j["status"] == "waiting_approval")
        self.transitions[job_id] = transitions
        status = self.api.server(name)
        require(status["status"] == "pending_approval" and status["job_id"] == job_id, "approval projection mismatch")
        require(self.version() == "1.0", "discovery changed installed package version")
        require([p["package"] for p in status["pending_updates"]] == [PACKAGE], "public/system packages entered fixture plan")
        return {"job_id": job_id, "approval_generation": status["approval_generation"]}

    def finish(self, name, identity, expected="succeeded"):
        self.api.request("POST", "/api/approve/" + name, identity)
        job, states = self.api.wait_job(identity["job_id"], lambda j: j["status"] in TERMINAL)
        self.transitions[identity["job_id"]].extend(states)
        require(job["status"] == expected, f"unexpected terminal result: {job}")
        return job

    def audit(self, name, action="update.complete"):
        path = "/api/audit-events?" + urllib.parse.urlencode({"target_name": name, "action": action})
        end = time.monotonic() + 5
        while time.monotonic() < end:
            items = self.api.request("GET", path)["items"]
            if items: return items[0], json.loads(items[0]["meta_json"])
            time.sleep(.05)
        raise AssertionError("missing completion audit")

    @contextmanager
    def scenario(self, name):
        started = time.monotonic()
        record = {"scenario": name, "status": "failed"}
        try:
            yield record
            record["status"] = "passed"
        except Exception as error:
            record["error"] = str(error)
            raise
        finally:
            record["duration_seconds"] = round(time.monotonic() - started, 3)
            self.records.append(record)
            print(name + ": " + record["status"], flush=True)

    def qualify_batch_interruption(self, record):
        name = "batch-interruption"
        self.fixture("reset")
        self.add_server(name)
        archive_passphrase = secrets.token_urlsafe(24)

        def wait_for_facts():
            deadline = time.monotonic() + 20
            while self.api.server(name)["status"] == "facts_refresh":
                require(time.monotonic() < deadline, "startup facts refresh did not finish")
                time.sleep(.1)

        def check_latch(expected_job):
            status = self.api.server(name)
            require(status.get("apt_reconciliation_required") and status.get("apt_reconciliation_job_id") == expected_job,
                    "APT latch or exact job disappeared while checking the host")

        def export():
            wait_for_facts()
            archive = self.api.request("POST", "/api/backup/export", {"passphrase": archive_passphrase}, binary=True)
            require(100 < len(archive) <= 16 * 1024 * 1024, "expected a bounded encrypted fixture archive")
            return archive

        def restore(archive):
            wait_for_facts()
            self.api.backup_archive("restore", archive, archive_passphrase)
            require(not self.api.request("GET", "/api/auth/status")["authenticated"], "restore retained the former session")
            self.api.request("POST", "/api/auth/login", {"username": "fixture-admin", "password": self.password})

        replaced_identity = self.api.server(name)["server_identity"]
        conflicting_archive = export()
        self.add_server(name)
        pre_incident_archive = export()
        server_identity = self.api.server(name)["server_identity"]
        require(server_identity != replaced_identity, "recreated fixture reused its inventory identity")
        initial_review = self.api.backup_archive("verify", conflicting_archive, archive_passphrase)
        require(initial_review["restore_ready"] and initial_review["installation_review"]["state"] == "ready",
                "archive did not verify before any live APT incident existed")
        batch_id = uuid.uuid4().hex
        batch_path = "/api/status/batches/" + batch_id
        self.api.request("POST", "/api/status/batches", {"id": batch_id, "action": "update",
            "targets": [{"name": name, "server_identity": server_identity}]}, allowed=(202,))

        def batch_host():
            batch = self.api.request("GET", batch_path)["batch"]
            require(batch["id"] == batch_id and len(batch["hosts"]) == 1 and
                    batch["hosts"][0]["server_identity"] == server_identity, "batch host identity changed")
            return batch["hosts"][0]

        job_id = None
        end = time.monotonic() + 15
        while time.monotonic() < end:
            host = batch_host()
            job_id = host.get("job_id")
            if job_id or host["state"] not in ("queued", "admitting"):
                break
            time.sleep(.1)
        require(job_id, "batch never admitted a job")
        identity = self.start_update(name, job_id)

        def upgrades():
            return int(self.target("awk", '$3 == "upgrade" && $4 ~ /^slu-ci-fixture(:all)?$/ && $5 == "1.0" && $6 == "2.0" {n++} END {print n+0}',
                                   "/var/log/dpkg.log"))

        baseline_upgrades = upgrades()
        self.target("touch", "/run/slu-hold-mutation")
        try:
            self.api.request("POST", "/api/approve/" + name, identity)
            self.wait_file("/run/slu-mutation-started")
            self.target("fuser", "/var/lib/dpkg/lock")
            require(self.api.job(job_id)["phase"] == "apt_upgrade", "job did not persist its mutation phase")
            require(self.owned("container", self.app_name), "application ownership mismatch")
            self.docker("kill", self.app_name)
            self.docker("start", self.app_name)
            self.connect_app()
            self.api.request("POST", "/api/auth/login", {"username": "fixture-admin", "password": self.password})
            self.target("fuser", "/var/lib/dpkg/lock")
            host = batch_host()
            job = self.api.job(job_id)
            require(job["status"] == "failed" and job["error_class"] == "reconciliation_required" and
                    host.get("job_id") == job_id and host.get("reconciliation_required") and
                    host.get("diagnostic_available") and not host.get("retryable"),
                    "restart did not preserve the batch job and its reconciliation requirement")
            check_latch(job_id)
            logs_path = f"/api/jobs/{job_id}/logs"
            log_head = self.api.request("GET", logs_path + "?limit=1")
            require(log_head["has_more"], "interrupted job must have multiple retained log fragments")
            log_tail_path = f"{logs_path}?after_seq={log_head['next_sequence']}&limit=500"
            log_tail = self.api.request("GET", log_tail_path)
            wait_for_facts()
            review = self.api.backup_archive("verify", conflicting_archive, archive_passphrase)
            require(review["restore_ready"] and review["installation_review"]["state"] == "blocked",
                    "review failed to distinguish a valid archive from an APT conflict on this installation")
            conflicts = review["installation_review"]["conflicts"]
            require(len(conflicts) == 1 and conflicts[0]["code"] == "apt_target_changed"
                    and conflicts[0]["server"] == name and conflicts[0]["report_url"] == f"/api/reports/jobs/{job_id}",
                    "review did not identify the replaced server and the exact authorized report")
            conflict = self.api.backup_archive("restore", conflicting_archive, archive_passphrase, allowed=(409,))
            require("conflicts with APT reconciliation evidence" in conflict["error"]
                    and self.api.server(name)["server_identity"] == server_identity
                    and self.api.server(name).get("job_id") == job_id
                    and self.api.job(job_id)["error_class"] == "reconciliation_required",
                    "restore with a reused name did not preserve the live installation and incident")
            restore(pre_incident_archive)
            check_latch(job_id)
            require(self.api.job(job_id)["error_class"] == "reconciliation_required",
                    "restore of a pre-incident archive lost the live APT reconciliation job")
            self.docker("restart", "--timeout", "25", self.app_name)
            self.connect_app()
            self.api.request("POST", "/api/auth/login", {"username": "fixture-admin", "password": self.password})
            check_latch(job_id)
            require(self.api.job(job_id)["status"] == "failed",
                    "restart after restore lost the live APT reconciliation job")
            require(self.api.request("GET", log_tail_path) == log_tail,
                    "restart after restore changed the interrupted job's log fragments or cursor")
            self.api.request("PUT", "/api/servers/" + name, {
                "name": name, "host": self.ssh_host, "port": self.ssh_port + 1, "user": "root",
            }, allowed=(409,))
            for action in ("update", "autoremove"):
                rejection = self.api.request("POST", f"/api/{action}/{name}", allowed=(409,))
                require("APT reconciliation is required" in rejection["error"],
                        f"{action} was not blocked by the recovered APT reconciliation requirement")

            wait_for_facts()
            locked_repair_id = self.api.request("POST", "/api/repair/" + name,
                                                {"confirm": True, "job_id": job_id})["job_id"]
            locked_repair, _ = self.api.wait_job(locked_repair_id, lambda j: j["status"] in TERMINAL, seconds=15)
            require(locked_repair["status"] == "failed" and locked_repair["error_class"] == "reconciliation_required" and
                    "APT/DPKG repair blocked: package-manager lock is active." in locked_repair["logs_text"],
                    "repair did not respect the active lock and preserve the reconciliation requirement")
            check_latch(locked_repair_id)
            restore(pre_incident_archive)
            require(self.api.server(name).get("job_id") == locked_repair_id
                    and self.api.job(job_id)["error_class"] == "reconciliation_required"
                    and self.api.request("GET", log_tail_path) == log_tail,
                    "restore after failed repair lost the original interrupted mutation report or the active repair job")
            self.api.request("POST", "/api/repair/" + name,
                             {"confirm": True, "job_id": job_id}, allowed=(409,))
            require(upgrades() == baseline_upgrades + 1, "APT mutation was not attempted exactly once")
        finally:
            self.target("rm", "/run/slu-hold-mutation")

        self.target("sh", "-c", "for i in $(seq 1 100); do fuser /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/cache/apt/archives/lock /var/lib/apt/lists/lock >/dev/null 2>&1 || exit 0; sleep .1; done; exit 1")
        self.target("sh", "-c", "rm /etc/ssh/ssh_host_*; ssh-keygen -A >/dev/null")
        require(self.owned("container", self.container), "target ownership mismatch")
        self.docker("kill", "--signal", "HUP", self.container)
        time.sleep(.3)
        self.api.request("POST", "/api/hostkeys/clear", {"host": self.ssh_host, "port": self.ssh_port})
        verified_key = self.trust()
        require(verified_key != self.original_fingerprint, "fixture did not negotiate a new host key")
        rejected_id = self.api.request("POST", "/api/repair/" + name,
                                       {"confirm": True, "job_id": locked_repair_id})["job_id"]
        rejected, _ = self.api.wait_job(rejected_id, lambda j: j["status"] in TERMINAL)
        require(rejected["status"] == "failed" and "SSH host key differs" in rejected["logs_text"],
                "newly trusted host key did not block repair before executing a command")
        check_latch(rejected_id)
        self.api.request("POST", "/api/repair/" + name,
                         {"confirm": True, "job_id": locked_repair_id, "verified_host_key": verified_key}, allowed=(409,))
        pending_repair_archive = export()
        repair_id = self.api.request("POST", "/api/repair/" + name,
                                    {"confirm": True, "job_id": rejected_id, "verified_host_key": verified_key})["job_id"]
        event, facts = self.audit(name, "apt_repair.start")
        require(event["actor"] == "account:" + str(self.identity["id"]) and event["status"] == "started" and
                facts.get("account_id") == self.identity["id"] and
                facts.get("job_id") == repair_id and facts.get("reconciliation_job_id") == rejected_id and
                facts.get("previous_host_fingerprint") == self.original_fingerprint and
                facts.get("independently_verified_host_fingerprint") == verified_key,
                "rotated host key confirmation did not retain the operator, job and fingerprint audit evidence")
        repaired, _ = self.api.wait_job(repair_id, lambda j: j["status"] in TERMINAL)
        require(repaired["status"] == "succeeded" and not self.api.server(name).get("apt_reconciliation_required"),
                "explicit repair did not reconcile the restarted host")
        require(self.target("dpkg", "--audit").strip() == "" and self.version() == "2.0" and
                upgrades() == baseline_upgrades + 1, "repair did not verify APT state without replaying the upgrade")
        # An intervening restore with no archived incident must still preserve
        # the repair needed to settle the next, newer archive.
        restore(pre_incident_archive)
        repaired_review = self.api.backup_archive("verify", pending_repair_archive, archive_passphrase)
        require(repaired_review["restore_ready"] and repaired_review["installation_review"]["state"] == "ready",
                "review did not accept the later verified repair for this archive")
        restore(pending_repair_archive)
        require(not self.api.server(name).get("apt_reconciliation_required") and self.api.job(repair_id)["status"] == "succeeded"
                and upgrades() == baseline_upgrades + 1,
                "restoring an older pending-repair archive reopened a resolved incident")
        record.update(batch_id=batch_id, job_id=job_id, error_class=job["error_class"],
                      mutation_attempts=1, locked_repair_job_id=locked_repair_id,
                      repair_job_id=repair_id, changed_key_rejection_job_id=rejected_id,
                      live_reconciliation_after_restore="passed", repaired_reconciliation_after_restore="passed",
                      conflicting_inventory_restore="passed",
                      final_version=self.version())

    def qualify_restore_crash(self, record):
        # The VM runner imports the shared harness without the Docker target.
        from target import WEBHOOK_PORT

        name = "restore-crash"
        credentials = {"username": "fixture-admin", "password": self.password}
        passphrase = secrets.token_urlsafe(24)
        self.redactions.append(passphrase)
        self.api.include_error_body = False
        record["checkpoint"] = "export"
        self.fixture("reset")
        self.fixture("track-apt")
        self.api.request("POST", "/api/hostkeys/clear", {"host": self.ssh_host, "port": self.ssh_port})
        self.trust()
        known_hosts = self.work / "known_hosts"
        trusted_hosts = known_hosts.read_bytes()
        require(trusted_hosts, "trusted fixture host key was not saved")
        self.add_server(name)
        server_identity = self.api.server(name)["server_identity"]
        template = '{{ (index .NetworkSettings.Networks "' + self.network + '").IPAddress }}'
        address = self.docker("inspect", "--format", template, self.container).strip()
        require(ipaddress.IPv4Address(address).is_private, "webhook receiver must use the owned private bridge")
        url = f"http://{address}:{WEBHOOK_PORT}/receive"
        self.redactions.extend([url, address])
        settings = self.api.request("PUT", "/api/notifications/settings", {
            "enabled": True, "webhook_url_intent": "replace", "webhook_url": url, "event_types": [APT_EVENT],
        })
        require(settings["enabled"] and settings["webhook_configured"], "fixture webhook was not enabled")
        archive = self.api.request("POST", "/api/backup/export", {"passphrase": passphrase}, binary=True)
        require(100 < len(archive) <= 16 * 1024 * 1024, "expected a bounded encrypted archive")

        record["checkpoint"] = "apt-interruption"
        identity = self.start_update(name)
        job_id = identity["job_id"]
        self.target("touch", "/run/slu-hold-mutation")
        try:
            self.api.request("POST", "/api/approve/" + name, identity)
            self.wait_file("/run/slu-mutation-started")
            require(self.api.job(job_id)["phase"] == "apt_upgrade", "APT mutation phase did not persist")
            self.kill_app()
            self.docker("start", self.app_name)
            self.connect_app(include_error_body=False)
            self.api.request("POST", "/api/auth/login", credentials)
        finally:
            self.target("rm", "-f", "/run/slu-hold-mutation")
        report_path = f"/api/reports/jobs/{job_id}"
        job = self.api.job(job_id)
        status = self.api.server(name)
        require(job["status"] == "failed" and job["error_class"] == "reconciliation_required"
                and status.get("apt_reconciliation_required") and status.get("apt_reconciliation_job_id") == job_id,
                "APT interruption did not create the original incident")
        report = self.api.request("GET", report_path, binary=True)
        require(report.startswith(f"# Update Job Report {job_id}\n".encode()), "original job report did not match")
        until(lambda: self.version() == "2.0" and not self.target("dpkg", "--audit").strip(),
              "original package mutation did not settle")

        record["checkpoint"] = "notification-delivery"
        receipts_path = "/var/lib/slu-fixture/webhook-receipts"

        def receipts():
            return [json.loads(line) for line in self.target("cat", receipts_path).splitlines()]

        def execution_counts():
            calls = self.target("cat", "/var/lib/slu-fixture/apt-invocations").splitlines()
            return {action: calls.count(action) for action in ("update", "upgrade", "full-upgrade", "autoremove")}

        def successful_delivery():
            history = self.api.request("GET", f"/api/notifications/delivery-history?job_id={job_id}")["items"]
            return len(history) == 1 and history[0]["state"] == "succeeded" and history[0]["attempts"] == 1

        until(successful_delivery, "worker did not record the fixture delivery as successful")
        expected_receipts = [[APT_EVENT, name, job_id]]
        require(receipts() == expected_receipts, "receiver did not observe exactly one delivery for the original incident")
        commands = execution_counts()
        require(commands["update"] >= 1 and commands["upgrade"] + commands["full-upgrade"] >= 1,
                "command tracker did not observe the real APT run")
        db_uri = (self.work / "servers.db").as_uri()

        def persistence():
            with closing(sqlite3.connect(db_uri + "?mode=ro", uri=True, timeout=5)) as db:
                db.execute("BEGIN")
                incident = db.execute("SELECT status, error_class, apt_target FROM jobs WHERE id=?", (job_id,)).fetchone()
                chunks = db.execute("SELECT sequence, stream, data FROM job_log_chunks WHERE job_id=? ORDER BY sequence",
                                    (job_id,)).fetchall()
                delivered = db.execute(
                    "SELECT id, destination_fingerprint, state, attempts, json_extract(meta_json, '$.condition_id') "
                    "FROM notification_outbox WHERE event_type=? AND json_extract(meta_json, '$.job_id')=?",
                    (APT_EVENT, job_id)).fetchall()
                row = db.execute("SELECT state_json FROM notification_conditions WHERE id=1").fetchone()
                state = json.loads(row[0]) if row else {}
                admitted = False
                if len(delivered) == 1:
                    fingerprint, condition_id = delivered[0][1], delivered[0][4]
                    admitted = db.execute("SELECT 1 FROM notification_apt_admissions WHERE identity=?",
                                          (f"condition/{condition_id}/{fingerprint}",)).fetchone() == (1,)
                marker = db.execute("SELECT value FROM settings WHERE key='maintenance_state'").fetchone()
                return incident, chunks, delivered, state, admitted, json.loads(marker[0]) if marker else {}

        incident, chunks, delivered, _, admitted, _ = persistence()
        require(incident and incident[:2] == ("failed", "reconciliation_required") and incident[2] and chunks
                and len(delivered) == 1 and delivered[0][2:4] == ("succeeded", 1) and admitted,
                "original job, logs or successful delivery were missing")
        fingerprint, condition_id = delivered[0][1], delivered[0][4]
        require(fingerprint and condition_id, "delivery was not tied to the incident and configured destination")
        self.redactions.append(fingerprint)

        record["checkpoint"] = "restore-process-kill"
        until(lambda: self.api.server(name)["status"] != "facts_refresh", "startup facts refresh did not finish")
        review = self.api.backup_archive("verify", archive, passphrase)
        require(review["restore_ready"] and review["installation_review"]["state"] == "ready",
                "pre-incident archive did not verify for this installation")
        self.crash_during_restore(archive, passphrase)
        record["crash_confirmed_after_sqlite_replacement"] = True
        record["checkpoint"] = "staged-restore-evidence"
        current_incident, current_chunks, current_delivery, state, admitted, marker = persistence()
        require(marker.get("recovery_required") and marker.get("kind") == "backup_restore",
                "replacement database did not persist the recovery latch before runtime reload")
        require((current_incident, current_chunks, current_delivery) == (incident, chunks, delivered),
                "replacement database lost the exact job, logs or delivery before runtime reload")
        require(admitted and condition_id not in (state.get("Conditions") or {}),
                "replacement database did not stage the admission independently of runtime reconciliation")

        record["checkpoint"] = "recovery-restarts"
        observe = self.work / "observe-notifications"
        poll = self.work / "notification-poll-complete"
        paused = self.work / "notification-restore-paused"
        observe.touch(exist_ok=False)
        for restart in range(2):
            if restart:
                self.stop_app()
            poll.unlink(missing_ok=True)
            paused.unlink(missing_ok=True)
            self.docker("start", self.app_name)
            self.connect_app(recovering=True, include_error_body=False)
            maintenance = self.api.request("GET", "/api/maintenance")
            require(maintenance["active"] and maintenance["recovery_required"] and maintenance["kind"] == "backup_restore",
                    "startup did not preserve the interrupted restore recovery latch")
            for method, path in (("GET", report_path), ("POST", f"/api/update/{name}"), ("POST", f"/api/autoremove/{name}")):
                blocked = self.api.request(method, path, allowed=(503,))
                require(blocked.get("recovery_required"), "runtime bypassed the recovery latch")
            paused.unlink(missing_ok=True)
            until(paused.is_file, "notification worker did not reach the restore delivery gate")
            current_incident, current_chunks, current_delivery, _, admitted, _ = persistence()
            require(admitted and not poll.exists(), "notification worker passed the restore delivery gate")
            require((current_incident, current_chunks, current_delivery) == (incident, chunks, delivered)
                    and receipts() == expected_receipts and execution_counts() == commands,
                    "restart changed the original evidence, repeated a delivery or executed another APT command")
            record["verified_recovery_restarts"] = restart + 1

        record["checkpoint"] = "authorized-report"
        self.stop_app()
        # The HTTP API is unavailable while latched. Verify the disposable
        # replacement files offline before completing the documented release.
        with closing(sqlite3.connect(db_uri + "?mode=ro", uri=True, timeout=5)) as db:
            require(db.execute("PRAGMA quick_check").fetchall() == [("ok",)]
                    and db.execute("SELECT name, host, port, identity FROM servers").fetchall()
                    == [(name, self.ssh_host, self.ssh_port, server_identity)]
                    and known_hosts.read_bytes() == trusted_hosts,
                    "replacement persistence, inventory or host trust failed verification")
        recovery_marker = self.work / "servers.db.restore-recovery"
        marker = json.loads(recovery_marker.read_text())
        snapshots = marker["id"]
        require(Path(snapshots).name == snapshots and snapshots.startswith("slu-restore-rollback-")
                and (self.work / snapshots / "recovery.json").is_file() and marker.get("manifest_sha256"),
                "durable recovery marker did not locate the rollback manifest")
        self.qualify_offline_recovery_storage(snapshots, job_id)
        record["verified_offline_storage_retry_and_live_evidence"] = True
        damaged = b"qualification fixture with an unreadable SQLite header"
        (self.work / "servers.db").write_bytes(damaged)
        (self.work / "servers.db-wal").write_bytes(damaged)
        inspection = self.run_offline_recovery("--inspect")
        expected_set = {"id": snapshots, "ready": True, "servers": 1, "apt_reports": 1}

        def recovery_set(report, source):
            return (report["recovery_required"] and len(report["sets"]) == 1
                    and all(report["sets"][0].get(key) == value for key, value in expected_set.items())
                    and report["sets"][0]["evidence_source"] == source and bool(report["sets"][0]["storage"]))

        require(recovery_set(inspection, "sealed_rollback") and (self.work / "servers.db").read_bytes() == damaged,
                "offline recovery inspection did not validate the sealed set without changing the damaged SQLite")
        self.interrupt_offline_recovery(snapshots)
        retry = self.run_offline_recovery("--inspect")
        require(recovery_set(retry, "live_database"),
                "interrupted offline recovery did not preserve the validated set and latch")
        (self.work / "servers.db").write_bytes(damaged)
        (self.work / "servers.db-wal").write_bytes(damaged)
        require(recovery_set(self.run_offline_recovery("--inspect"), "sealed_rollback"),
                "sealed recovery was unavailable on a new attempt")
        record["verified_interrupted_offline_recovery"] = True
        record["verified_unreadable_sqlite_recovery"] = True
        recovered = self.run_offline_recovery("--apply", snapshots)
        diagnosis = recovered.get("diagnosis", "")
        require(recovered["applied"] == snapshots and not recovered["recovery_required"]
                and Path(diagnosis).name == diagnosis and diagnosis.startswith("slu-recovery-diagnosis-")
                and (self.work / diagnosis / "recovery.json").is_file()
                and (self.work / diagnosis / "snapshot-0").read_bytes() == damaged
                and (self.work / diagnosis / "snapshot-1").read_bytes() == damaged,
                "offline recovery did not preserve diagnostics and release the verified installation")
        self.docker("start", self.app_name)
        self.connect_app(include_error_body=False)
        self.api.request("GET", report_path, allowed=(401,))
        self.api.request("POST", "/api/auth/login", credentials)
        require(self.api.request("GET", report_path, binary=True) == report,
                "authorized report differed from the original incident")
        for action in ("update", "autoremove"):
            blocked = self.api.request("POST", f"/api/{action}/{name}", allowed=(409,))
            require("APT reconciliation is required" in blocked["error"], "recovered APT latch did not block " + action)
        until(poll.is_file, "notification worker did not finish after offline recovery")
        require(poll.read_text() == fingerprint, "recovered worker did not observe the original enabled webhook")
        current_incident, current_chunks, current_delivery, state, admitted, _ = persistence()
        fact = (state.get("Conditions") or {}).get(condition_id, {}).get("Fact", {})
        require(fact.get("Active") and fact.get("TargetName") == name
                and json.loads(fact["MetaJSON"]).get("job_id") == job_id and admitted
                and (current_incident, current_chunks, current_delivery) == (incident, chunks, delivered),
                "notification worker did not observe the exact recovered incident and admission")
        require(receipts() == expected_receipts and execution_counts() == commands,
                "offline recovery repeated a webhook delivery or executed another APT command")
        record.update(job_id=job_id, authorized_report_preserved=True, webhook_deliveries=1,
                      extra_update_attempts=0, extra_autoremove_attempts=0)
        del record["checkpoint"]

    def crash_during_restore(self, archive, passphrase):
        (self.work / "arm-restore-crash").touch(exist_ok=False)
        with ThreadPoolExecutor(max_workers=1) as pool:
            request = pool.submit(self.api.backup_archive, "restore", archive, passphrase, timeout=45)
            killed = False
            try:
                until(lambda: request.done() or (self.work / "restore-db-replaced").is_file(),
                      "restore did not reach the SQLite replacement checkpoint", seconds=35)
                require(not request.done(), "restore completed before the crash checkpoint")
            finally:
                # Release an active request before the executor joins, even if
                # the controlling thread timed out or received SIGINT/SIGTERM.
                if not request.cancel() and not request.done():
                    self.kill_app()
                    killed = True
            require(killed, "restore connection closed before the fixture sent SIGKILL")
            try:
                request.result(timeout=5)
            except (http.client.RemoteDisconnected, ConnectionResetError):
                return
            raise AssertionError("restore request did not lose its connection to the killed process")

    def wait_for_rejected_restore_deliveries(self, destinations):
        # The 507 audit emits backup.restore while isolation is still inactive.
        # Each destination completes independently, even after the HTTP response.
        def delivered():
            history = self.api.request("GET", "/api/notifications/delivery-history")
            rows = [row for row in history["items"] if row["event_type"] == "backup.restore"]
            return (len(rows) == len(destinations)
                    and {row["destination"] for row in rows if row["state"] == "succeeded"} == destinations)

        until(delivered, "storage refusal notifications did not finish before isolation")

    def qualify_restore_isolation(self, record):
        # The previous qualification preserves an APT incident, so reuse its
        # healthy SSH target without deleting the blocked inventory entry.
        name = "restore-crash"
        credentials = {"username": "fixture-admin", "password": self.password}
        passphrase = secrets.token_urlsafe(24)
        self.redactions.append(passphrase)
        self.api.include_error_body = False
        self.api.request("PUT", "/api/notifications/settings", {
            "enabled": True, "webhook_url_intent": "preserve", "event_types": ["backup.restore"],
            "discord": {"enabled": True, "webhook_url_intent": "replace",
                        "webhook_url": "https://discord.com/api/webhooks/123456/slu-fixture"},
            "telegram": {"enabled": True, "credentials_intent": "replace",
                         "bot_token": "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghi", "chat_id": "-1001234567890"},
        })
        # Get a current facts observation so a refresh already under admission
        # cannot race the start of exclusive backup work.
        self.api.request("POST", f"/api/servers/{name}/facts/refresh", allowed=(200, 409))
        until(lambda: self.api.server(name)["status"] != "facts_refresh", "pre-restore facts did not settle")
        archive = self.api.request("POST", "/api/backup/export", {"passphrase": passphrase}, binary=True)
        record["checkpoint"] = "constrained-restore-storage"
        known_hosts = self.work / "known_hosts"
        original_trust = known_hosts.read_bytes()
        current_trust = original_trust + b"\n# storage qualification marker\n"
        known_hosts.write_bytes(current_trust)
        marker_key = "qualification_restore_storage"
        db_path = self.work / "servers.db"
        with closing(sqlite3.connect(db_path)) as db, db:
            db.execute("INSERT INTO settings(key,value) VALUES (?, 'current')", (marker_key,))

        def current_marker():
            with closing(sqlite3.connect(db_path)) as db:
                require(db.execute("PRAGMA quick_check").fetchall() == [("ok",)], "restore storage damaged SQLite")
                return db.execute("SELECT value FROM settings WHERE key=?", (marker_key,)).fetchone()

        preview = self.api.backup_archive("verify", archive, passphrase)
        require(preview["restore_ready"] and all(volume["state"] == "ready" for volume in preview["storage"])
                and any(volume["roles"] == ["preparation"] for volume in preview["storage"]),
                "adequate storage was not independently measured for preparation")
        require(self.owned("container", self.app_name), "application ownership mismatch")
        fill = """
import os
root = '/restore-temp'
stats = os.statvfs(root)
assert os.stat(root).st_dev != os.stat('/work').st_dev
assert 0 < stats.f_blocks * stats.f_frsize <= 32 * 1024 * 1024
fd = os.open(root + '/pressure', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
try:
    os.posix_fallocate(fd, 0, stats.f_bavail * stats.f_frsize - 4 * 1024 * 1024)
finally:
    os.close(fd)
"""
        try:
            self.docker("exec", self.app_name, "python3", "-c", fill)
            low = self.api.backup_archive("verify", archive, passphrase)
            require(not low["restore_ready"] and any(issue["code"] == "insufficient_storage" for issue in low["blockers"]),
                    "preview missed known insufficient preparation space")
            rejected = self.api.backup_archive("restore", archive, passphrase, isolate=True, allowed=(507,))
            require(rejected["code"] == "insufficient_storage"
                    and any(v["roles"] == ["preparation"] and v["required_bytes"] > v["available_bytes"]
                            for v in rejected["storage"]), "restore did not report measured shortage")
            require(current_marker() == ("current",) and known_hosts.read_bytes() == current_trust
                    and self.api.request("GET", "/api/installation/health")["restore_isolation"] == "inactive"
                    and not (self.work / "servers.db.restore-recovery").exists(),
                    "space rejection changed SQLite, host trust or the recovery state")
        finally:
            self.docker("exec", self.app_name, "rm", "-f", "/restore-temp/pressure")
        paused = self.work / "notification-restore-paused"
        paused.unlink(missing_ok=True)
        record["checkpoint"] = "isolated-restore"

        def ssh_connections():
            return self.docker("logs", self.container).count("Connection from ")

        def receipts():
            raw = self.target("cat", "/var/lib/slu-fixture/webhook-receipts")
            return [json.loads(line) for line in raw.splitlines()]

        traffic = {}
        record["isolation_traffic"] = traffic

        def sample_traffic(phase):
            ssh, delivery = ssh_connections(), receipts()
            traffic[phase] = {"ssh_connections": ssh, "notification_receipts": len(delivery)}
            return ssh, delivery

        destinations = {"webhook", "discord", "telegram"}
        self.wait_for_rejected_restore_deliveries(destinations)
        baseline_ssh, baseline_receipts = sample_traffic("before_restore")
        require(baseline_ssh > 0, "SSH fixture did not instrument connections")
        restored = self.api.backup_archive("restore", archive, passphrase, isolate=True)
        require(restored["restore_isolated"], "restore did not enter isolation")
        require(current_marker() is None and known_hosts.read_bytes() == original_trust,
                "restore did not replace SQLite data and host trust after space was released")
        record["verified_storage_shortage_and_retry"] = True
        self.api.request("POST", "/api/auth/login", credentials)
        require(self.api.request("GET", "/api/installation/health")["restore_isolation"] == "active"
                and self.api.server(name)["name"] == name,
                "restored inventory was unavailable or isolation was inactive")
        self.api.request("GET", "/api/update-policies")
        self.api.request("GET", f'/api/reports/jobs/{restored["job_id"]}', binary=True)
        until(paused.is_file, "isolation was not observed by the notification worker")
        for path in (f"/api/update/{name}", f"/api/servers/{name}/facts/refresh",
                     "/api/status/batches", "/api/hostkeys/scan", "/api/notifications/test"):
            failure = self.api.request("POST", path, {}, allowed=(409,))
            require(failure["code"] == "restore_isolated", "an outbound API bypassed isolation")

        sample_traffic("after_initial_isolation")
        record["checkpoint"] = "restart-and-restore"
        self.stop_app()
        paused.unlink(missing_ok=True)
        self.docker("start", self.app_name)
        self.connect_app(include_error_body=False)
        self.api.request("POST", "/api/auth/login", credentials)
        require(self.api.request("GET", "/api/installation/health")["restore_isolation"] == "active",
                "restart lost local isolation")
        self.api.request("POST", "/api/auth/reauthenticate", {"password": self.password})
        sample_traffic("after_restart")
        repeated = self.api.backup_archive("restore", archive, passphrase)
        require(repeated["restore_isolated"], "restored settings cleared existing isolation")
        self.api.request("POST", "/api/auth/login", credentials)
        until(paused.is_file, "notification pause was lost during restart")
        final_ssh, final_receipts = sample_traffic("after_repeat_restore")
        traffic["same_receipts_as_baseline"] = final_receipts == baseline_receipts
        require(final_ssh == baseline_ssh and traffic["same_receipts_as_baseline"],
                "SSH or notification traffic left the isolated installation")
        queued = self.api.request("GET", "/api/notifications/delivery-history")["items"]
        require({row["destination"] for row in queued
                 if row["event_type"] == "backup.restore" and row["state"] == "pending"} == destinations,
                "the receipt fixture never had an eligible delivery queued for every destination")

        record["checkpoint"] = "explicit-resumption"
        route = "/api/backup/restore-isolation/resume"
        anonymous = API(int(self.api.base.rsplit(":", 1)[1]), include_error_body=False)
        anonymous.request("POST", route, {"confirmation": "RESUME"}, allowed=(401,))
        self.api.request("POST", route, {"confirmation": ""}, allowed=(400,))
        self.api.request("POST", "/api/auth/reauthenticate", {"password": self.password})
        preview = self.api.request("GET", route + "-preview")
        require({queue["destination"] for queue in preview["impact"]["notifications"]
                 if queue["pending"] > 0} == destinations, "the preview omitted paused delivery queues")
        require(ssh_connections() == baseline_ssh and len(receipts()) == len(baseline_receipts),
                "the preview initiated external work")
        require(self.api.request("POST", route, {"confirmation": "RESUME",
                                                "preview_token": preview["token"]})["restore_isolation"] == "inactive",
                "authorized resumption did not lift isolation")
        self.api.request("POST", "/api/hostkeys/scan", {"host": self.ssh_host, "port": self.ssh_port})
        require(ssh_connections() > baseline_ssh, "authorized SSH did not return after resumption")
        until(lambda: {row[3] if len(row) == 4 else "webhook"
                       for row in receipts()[len(baseline_receipts):] if row[0] == "backup.restore"} == destinations,
              "queued notifications did not return to every destination after resumption")
        record.update(verified_restart=True, verified_subsequent_restore=True, isolated_ssh_connections=0,
                      isolated_webhook_deliveries=0, isolated_native_deliveries=0,
                      resumed_notification_destinations=sorted(destinations), authorized_work_resumed=True)
        del record["checkpoint"]

    def qualify_cold_restore_apt_validation(self, record):
        record["checkpoint"] = "prepare-targets"
        healthy = "recovery-healthy"
        incomplete = "recovery-incomplete"
        unreachable = "recovery-unreachable"
        targets = {healthy: self.name + "-apt-ok", incomplete: self.name + "-apt-bad", unreachable: self.name + "-apt-away"}
        addresses = {}
        credentials = {"username": "fixture-admin", "password": self.password}
        for name in (healthy, incomplete):
            target = targets[name]
            self.docker("run", "-d", "--name", target, "--network", self.network,
                        "--label", LABEL + "=" + self.owner, "--env", "SLU_FIXTURE_OWNER=" + self.owner,
                        "--cap-add=SYS_PTRACE", "--pids-limit", "256", "--memory", "768m", self.image)
            require(self.owned("container", target), "restore validation target ownership mismatch")
            networks = json.loads(self.docker("inspect", "--format", "{{json .NetworkSettings.Networks}}", target))
            address = networks[self.network]["IPAddress"]
            require(address, "restore validation target has no private bridge address")
            addresses[name] = (address, 22)
            self.docker("exec", "-i", target, "chpasswd", data=f"root:{self.password}\n".encode())

            def scan_key():
                try:
                    return self.api.request("POST", "/api/hostkeys/scan", {"host": address, "port": 22})
                except AssertionError:
                    return None

            scan = until(scan_key, "restore validation SSH target did not start")
            key_files = {"ssh-ed25519": "ed25519", "ssh-rsa": "rsa", "ecdsa-sha2-nistp256": "ecdsa"}
            path = "/etc/ssh/ssh_host_" + key_files[scan["algorithm"]] + "_key.pub"
            fingerprint = self.docker("exec", target, "ssh-keygen", "-E", "sha256", "-lf", path).split()[1]
            require(scan["fingerprint_sha256"] == fingerprint, "validation target key mismatch")
            self.api.request("POST", "/api/hostkeys/trust",
                             {"host": address, "port": 22, "fingerprint_sha256": fingerprint})
        addresses[unreachable] = (addresses[healthy][0], 2222)
        for name, (address, port) in addresses.items():
            self.api.request("POST", "/api/servers", {"name": name, "host": address, "port": port,
                             "user": "root", "pass": self.password}, allowed=(201,))

        until(lambda: all(s["status"] != "facts_refresh" for s in self.api.request("GET", "/api/servers")),
              "pre-archive facts did not settle")
        archive, passphrase = self.verified_secondary_archive(record, credentials)
        self.stop_app()
        self.qualify_offline_archive_verification(record, archive)
        self.docker("exec", targets[incomplete], "dpkg", "--unpack", "/srv/slu-packages/2.0.deb")
        require(self.docker("exec", targets[incomplete], "dpkg", "--audit").strip(),
                "incomplete fixture did not simulate an unfinished package configuration")

        cold = self.work / "cold-recovery"
        cold.mkdir(mode=0o700)
        copy_assets(cold)
        shutil.copy2(self.work / "webserver", cold / "webserver")
        (cold / "known_hosts").touch(mode=0o600)
        env = app_environment(Path("/work"), 8080)
        env.update(DEBIAN_UPDATER_LISTEN_ADDR=":8080", DEBIAN_UPDATER_HOST_FACTS_AUTO_REFRESH_ENABLED="false")
        cold_name = self.app_name + "-cold"
        self.docker("run", "-d", "--name", cold_name, "--network", self.network,
                    "--label", LABEL + "=" + self.owner, "--user", f"{os.getuid()}:{os.getgid()}",
                    "--pids-limit", "256", "--memory", "512m", "-p", "127.0.0.1::8080",
                    "--mount", f"type=bind,src={cold},dst=/work", "--workdir", "/work",
                    "--entrypoint", "/work/webserver",
                    *(item for key, value in env.items() for item in ("--env", key + "=" + value)), self.image)
        def check_running(remaining):
            require(self.docker("inspect", "--format", "{{.State.Running}}", cold_name,
                                timeout=min(20, remaining)).strip() == "true",
                    "recovery installation exited before readiness")

        def connect_recovery():
            require(self.owned("container", cold_name), "recovery installation ownership mismatch")
            host, port = self.docker("port", cold_name, "8080/tcp").strip().rsplit(":", 1)
            validate_local_endpoint(host, int(port))
            client = API(int(port), include_error_body=False)
            wait_for_app(client, check_running=check_running)
            return client

        api = connect_recovery()
        api.request("POST", "/api/auth/setup", credentials)

        def package_state(name):
            return self.docker("exec", targets[name], "sha256sum", "/var/lib/dpkg/status")

        initial = {name: package_state(name) for name in (healthy, incomplete)}
        record["checkpoint"] = "restore-and-probe"
        restored = api.backup_archive("restore", archive, passphrase)
        require(restored["restore_isolated"], "foreign archive did not activate the validation gate")
        api.request("POST", "/api/auth/login", credentials)
        api.request("POST", "/api/auth/reauthenticate", {"password": self.password})
        identities = {name: api.server(name)["server_identity"] for name in targets}
        for name in targets:
            fail = api.request("POST", f"/api/update/{name}", allowed=(409,))
            require(fail["code"] == "restore_isolated", "package work entered during restore validation")
        route = "/api/backup/restore-isolation/apt-check"
        selection = [{"name": name, "identity": identities[name]} for name in (healthy, incomplete, unreachable)]
        response = api.request("POST", route, {"targets": selection}, timeout=55)
        require([(fact["name"], fact["identity"], fact["state"]) for fact in response["results"]] == [
            (healthy, identities[healthy], "healthy"),
            (incomplete, identities[incomplete], "dpkg_incomplete"),
            (unreachable, identities[unreachable], "unreachable"),
        ], "the validation batch did not report distinct results in selection order")
        require(all(package_state(name) == digest for name, digest in initial.items()), "a validation probe changed package state")
        record["checkpoint"] = "resume-and-run-batch"
        preview = api.request("GET", "/api/backup/restore-isolation/resume-preview")
        impact = {host["name"]: host for host in preview["impact"]["hosts"]}
        require(impact[healthy]["allowed"] and not impact[incomplete]["allowed"] and not impact[unreachable]["allowed"],
                "the resumption preview did not distinguish verified and blocked hosts")
        api.request("POST", "/api/backup/restore-isolation/resume",
                    {"confirmation": "RESUME", "preview_token": preview["token"]})
        for name in (incomplete, unreachable):
            fail = api.request("POST", f"/api/autoremove/{name}", allowed=(409,))
            require(fail["reason_code"] == "restore_apt_validation_required", "recovery released an unverified host")
        batch_id = uuid.uuid4().hex
        api.request("POST", "/api/status/batches", {"id": batch_id, "action": "autoremove", "targets": [
            {"name": name, "server_identity": identities[name]} for name in (healthy, incomplete)
        ]}, allowed=(202,))

        def batch_results():
            batch = api.request("GET", "/api/status/batches/" + batch_id)["batch"]
            hosts = {row["name"]: row for row in batch["hosts"]}
            if hosts[healthy].get("job_id") and hosts[incomplete]["state"] not in ("queued", "admitting"):
                return hosts
            return None

        hosts = until(batch_results, "batch did not reach partial admission")
        require(not hosts[incomplete].get("job_id") and package_state(incomplete) == initial[incomplete],
                "batch dispatched package work for the incomplete host")
        job, _ = api.wait_job(hosts[healthy]["job_id"], lambda job: job["status"] in TERMINAL)
        require(job["status"] == "succeeded", "the validated healthy host could not resume package work")
        record["checkpoint"] = "restart-and-verify-gate"
        self.docker("restart", cold_name)
        api = connect_recovery()
        api.request("POST", "/api/auth/login", credentials)
        fail = api.request("POST", f"/api/update/{incomplete}", allowed=(409,))
        require(fail["reason_code"] == "restore_apt_validation_required", "restart released an unverified host")
        record.update(read_only_probes=True, batched_restore_apt_checks=True, healthy_host_resumed=True, incomplete_host_blocked=True,
                      unreachable_host_blocked=True, gated_after_restart=True, partial_batch_admission=True)
        del record["checkpoint"]

    def qualify_offline_archive_verification(self, record, archive):
        record["checkpoint"] = "offline-archive-verification"
        fixture = self.work / "offline-verification"
        fixture.mkdir(mode=0o700)
        (fixture / "secondary.slubkp").write_bytes(archive)
        # The passphrase already exists in the disposable primary fixture.
        shutil.copy2(self.work / "archive-mount-probe" / "passphrase", fixture / "passphrase")
        runner = """
import json
import os
from pathlib import Path
import resource
import signal
import subprocess

target = Path('/recovery/servers.db')
assert not target.exists()
with open('/small/pressure', 'wb') as pressure:
    stats = os.statvfs('/small')
    os.posix_fallocate(pressure.fileno(), 0, stats.f_bavail * stats.f_frsize - 1024 * 1024)
args = ['/webserver', 'backup', 'verify', '--archive', '/input/secondary.slubkp',
        '--passphrase-file', '/input/passphrase', '--json', '--work-dir']
failed = subprocess.run([*args, '/small'], capture_output=True, text=True, timeout=30)
assert failed.returncode == 5
low = json.loads(failed.stdout)
assert low['status'] == 'insufficient_storage' and not low['archive_verified']
assert any(v['roles'] == ['preparation'] and v['state'] == 'insufficient'
           and v['required_bytes'] > v['available_bytes'] for v in low['storage'])
assert set(os.listdir('/small')) == {'pressure'} and not list(target.parent.iterdir())
read_only = subprocess.run([*args, '/input'], capture_output=True, text=True, timeout=30)
assert read_only.returncode == 1
assert json.loads(read_only.stdout)['status'] == 'verification_io_error'

def constrain_spool_size():
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    resource.setrlimit(resource.RLIMIT_FSIZE, (1, 1))

write_failed = subprocess.run([*args, '/ample'], capture_output=True, text=True, timeout=30,
                              preexec_fn=constrain_spool_size)
assert write_failed.returncode == 1, write_failed.stdout
assert json.loads(write_failed.stdout)['status'] == 'verification_io_error'
assert not list(Path('/ample').iterdir())
unreadable_extraction = subprocess.run([*args, '/ample'], capture_output=True, text=True,
                                       timeout=30, umask=0o777)
assert unreadable_extraction.returncode == 1, unreadable_extraction.stdout
assert json.loads(unreadable_extraction.stdout)['status'] == 'verification_io_error'
assert not list(Path('/ample').iterdir())
target.write_bytes(b'unreadable fixture database')
trust = target.with_name('known_hosts')
trust.write_bytes(b'fixture trust')
marker = target.with_suffix('.db.restore-recovery')
marker.write_bytes(b'fixture recovery lock')
workspace = Path('/ample/review?workspace') / ' '
workspace.mkdir(parents=True)
checked = subprocess.run([*args, workspace.name], cwd=workspace.parent,
                         capture_output=True, text=True, timeout=30)
assert checked.returncode == 0, checked.stdout
good = json.loads(checked.stdout)
assert good['archive_verified'] and good['target_status'] == 'not_inspected'
assert all(v['roles'] == ['preparation'] for v in good['storage'])
assert not list(workspace.iterdir())
assert set(target.parent.iterdir()) == {target, trust, marker}
assert target.read_bytes() == b'unreadable fixture database'
assert trust.read_bytes() == b'fixture trust' and marker.read_bytes() == b'fixture recovery lock'
"""
        self.docker("run", "--rm", "--network", "none", "--read-only",
                    "--label", LABEL + "=" + self.owner, "--user", f"{os.getuid()}:{os.getgid()}",
                    "--pids-limit", "64", "--memory", "512m",
                    "--env", "DEBIAN_UPDATER_DB_PATH=/recovery/servers.db",
                    "--tmpfs", "/small:rw,nosuid,nodev,size=32m,mode=1777",
                    "--tmpfs", "/ample:rw,nosuid,nodev,size=64m,mode=1777",
                    "--tmpfs", "/recovery:rw,nosuid,nodev,size=4m,mode=1777",
                    "--mount", f"type=bind,src={fixture},dst=/input,readonly",
                    "--mount", f"type=bind,src={self.work / 'webserver'},dst=/webserver,readonly",
                    "--entrypoint", "/usr/bin/python3", self.image, "-c", runner, timeout=65)
        record["verified_offline_archive_with_constrained_workspace"] = True

    def control_backup_during_secondary_outage(self, record, primary_archives, before_export):
        control = {"initial_state": "not_started", "terminal_state": "not_observed",
                   "verified_publication": False}
        record["secondary_outage_control"] = control
        endpoint = "/api/backup/automation"
        previous = self.api.request("GET", endpoint, timeout=4)
        previous_ids = {row["id"] for row in previous["catalog"]["archives"]}
        states = {"succeeded", "deferred", "failed", "running", "suspended", "disabled", "configured"}

        def accepted_state(response):
            state = response.get("state") if isinstance(response, dict) else None
            if isinstance(state, str) and state in states:
                return state
            if isinstance(response, dict) and response.get("error") == "maintenance mode active":
                return "maintenance"
            return "unexpected"

        try:
            result = self.api.request("POST", endpoint + "/run", allowed=(200, 503), timeout=20)
        except (AssertionError, OSError, ValueError):
            control["terminal_state"] = "request_failed"
            raise AssertionError("primary control returned an error during the secondary outage") from None
        control["initial_state"] = accepted_state(result)

        def completed(response):
            state = accepted_state(response)
            if state in ("deferred", "running", "maintenance"):
                return False
            control["terminal_state"] = state
            require(state == "succeeded", "primary control ended with state " + state)
            require(response.get("last_success_at") and response["last_success_at"] != previous.get("last_success_at"),
                    "primary control did not record a new completion")
            return response

        final = completed(result)
        if not final:
            deadline = time.monotonic() + 18
            while (remaining := deadline - time.monotonic()) > 0:
                try:
                    response = self.api.request("GET", endpoint, allowed=(200, 503), timeout=min(4, remaining))
                except (AssertionError, OSError, ValueError):
                    if time.monotonic() >= deadline:
                        break
                    control["terminal_state"] = "request_failed"
                    raise AssertionError("could not read primary control status during the secondary outage") from None
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                final = completed(response)
                if final:
                    break
                time.sleep(min(.1, remaining))
            if not final:
                control["terminal_state"] = "timed_out"
                raise AssertionError("primary control did not finish during the secondary outage")
        new_names = {file.name for file in primary_archives.glob("*.slubkp")} - before_export
        require(len(new_names) == 1, "fixture did not publish exactly one new source archive")
        new_name = next(iter(new_names))
        with (primary_archives / new_name).open("rb") as archive:
            digest = hashlib.file_digest(archive, "sha256").hexdigest()
        published = [row for row in final["catalog"]["archives"] if row["id"] not in previous_ids]
        require(len(published) == 1 and published[0].get("sha256") == digest
                and published[0].get("availability") == "present" and published[0].get("verification") == "verified"
                and published[0].get("last_verified_at") and published[0].get("job_id"),
                "new primary archive did not match a verified catalog publication")
        control["verified_publication"] = True
        return new_name

    def verified_secondary_archive(self, record, credentials):
        record["checkpoint"] = "secondary-validation"
        self.api.request("POST", "/api/auth/reauthenticate", {"password": self.password})
        self.api.request("POST", "/api/backup/automation/secondary/validate")
        primary = self.work / "archive-mount-probe"
        secondary = self.secondary_work
        directory = secondary / "archives"

        def secondary_verified():
            status = self.api.request("GET", "/api/backup/automation")["secondary"]
            state = status.get("state")
            record["secondary_observation"] = {
                "state": state if state in ("verified", "degraded", "pending", "integrity_pending",
                                            "waiting", "validation_required") else "unexpected",
                "pending": status["pending"],
                "captured": bool(status.get("captured_at")),
                "waiting_for_mount": bool(status.get("waiting_for_mount")),
                "failed": status["failed"],
            }
            return status["state"] == "verified" and status.get("captured_at") and status["pending"] == 0

        until(secondary_verified, "secondary validation did not catch up an existing archive")
        caught_up = {file.name for file in directory.glob("*.slubkp")}
        before_export = {file.name for file in (primary / "archives").glob("*.slubkp")}
        require(len(caught_up) == 1 and caught_up <= before_export, "catch-up did not publish a registered archive")
        saved = secondary / "removed-mount"
        retry_marker = self.work / "arm-primary-control-retry"
        directory.rename(saved)
        directory.mkdir(mode=0o700)
        try:
            record["checkpoint"] = "secondary-mount-unavailable"
            primary_archives = primary / "archives"
            retry_marker.touch()
            try:
                new_name = self.control_backup_during_secondary_outage(record, primary_archives, before_export)
            finally:
                retry_marker.unlink()

            def mount_failure():
                status = self.api.request("GET", "/api/backup/automation")
                return status["secondary"].get("failure") == "storage_unavailable" and status["secondary"]["pending"] == 1

            until(mount_failure, "secondary outage did not become visible")
            require(not any(directory.iterdir()), "an unexpected mount was written")
            (self.work / "arm-secondary-copy-crash").touch()
        finally:
            directory.rmdir()
            saved.rename(directory)

        record["checkpoint"] = "secondary-copy-interrupted"
        until((self.work / "secondary-copy-interrupted").is_file, "partial copy checkpoint was not reached")
        self.kill_app()
        require(not (directory / new_name).exists(), "interrupted copy was published")
        require(len(list(directory.glob(".slu-secondary-*.tmp"))) == 1, "expected one incomplete copy")
        self.docker("start", self.app_name)
        self.connect_app()
        self.api.request("POST", "/api/auth/login", credentials)

        record["checkpoint"] = "secondary-copy-verified"
        until(secondary_verified, "secondary copy did not recover after restart")
        require({file.name for file in directory.glob("*.slubkp")} == caught_up | {new_name},
                "restart did not preserve exactly the caught-up and interrupted archives")
        primary_archive = primary / "archives" / new_name
        archive = (directory / new_name).read_bytes()
        require(archive == primary_archive.read_bytes(), "secondary archive changed the original encrypted bytes")
        (primary / "archives").rename(primary / "primary-unavailable-for-cold-restore")
        require(not primary_archive.exists(), "cold restoration still has access to the primary archive")
        passphrase = (primary / "passphrase").read_text().strip()
        record.update(verified_secondary_mount_guard=True, verified_secondary_interrupted_copy=True,
                      verified_secondary_catch_up=True,
                      secondary_archive_used_with_primary_unavailable=True)
        return archive, passphrase

    def configure_outage_backup(self):
        # Startup probes can briefly hold the primary slot. Only this refusal
        # precedes persistence. Never replay the subsequent control backup.
        def configured():
            result = self.api.request("PUT", "/api/backup/automation", {
                "enabled": False, "cadence": "daily", "time": "02:00", "weekday": 0,
                "include_known_hosts": True, "retain": 2,
            }, allowed=(200, 400))
            if result.get("error") == "primary backup storage is still being accessed":
                return False
            require(result.get("configured") is True, "backup configuration failed")
            return True

        until(configured, "primary backup storage remained busy", seconds=5)

    def qualify_backup_storage_outage(self, record):
        from target import WEBHOOK_PORT

        event = "backup.storage.unavailable"
        credentials = {"username": "fixture-admin", "password": self.password}
        self.api.request("POST", "/api/auth/login", credentials)
        self.api.request("POST", "/api/auth/reauthenticate", {"password": self.password})
        record["checkpoint"] = "primary-configuration"
        self.configure_outage_backup()
        record["checkpoint"] = "verified-publication"
        until(lambda: all(s["status"] != "facts_refresh" for s in self.api.request("GET", "/api/servers")),
              "pre-publication facts did not settle")
        self.api.request("POST", "/api/backup/automation/run")
        template = '{{ (index .NetworkSettings.Networks "' + self.network + '").IPAddress }}'
        address = self.docker("inspect", "--format", template, self.container).strip()
        require(ipaddress.IPv4Address(address).is_private, "receiver must use the owned private bridge")
        endpoint = f"http://{address}:{WEBHOOK_PORT}/receive"
        self.redactions.append(endpoint)
        self.api.request("PUT", "/api/notifications/settings", {
            "enabled": True, "webhook_url_intent": "replace", "webhook_url": endpoint, "event_types": [event],
            "discord": {"enabled": False, "webhook_url_intent": "preserve"},
            "telegram": {"enabled": False, "credentials_intent": "preserve"},
        })

        def archives():
            return self.api.request("GET", "/api/installation/health")["backup_archives"]

        def deliveries():
            history = self.api.request("GET", "/api/notifications/delivery-history?destination=webhook")
            return [item for item in history["items"] if item["event_type"] == event]

        def receipts():
            text = self.target("sh", "-c", "cat /var/lib/slu-fixture/webhook-receipts 2>/dev/null || true")
            return [item for item in map(json.loads, text.splitlines()) if item[0] == event]

        def covered():
            facts = archives()
            return (facts["recovery_point"]["state"] == "recent" and facts["verified"] == 1
                    and facts["storage_health"]["state"] == "available")

        until(covered, "no observed and verified fixture recovery point")
        mount = self.work / "archive-mount-probe"
        directory, removed = mount / "archives", mount / "temporarily-unmounted"
        record["checkpoint"] = "short-outage"
        directory.rename(removed)
        directory.mkdir(mode=0o700)
        try:
            until(lambda: archives()["storage_health"]["state"] == "unavailable",
                  "replacement mount directory was not detected")
            refusal = self.api.request("POST", "/api/backup/automation/run", allowed=(409,))
            require(refusal.get("error") == "approved primary backup directory is unavailable or has been replaced",
                    "control backup did not explicitly refuse the replacement primary mount")
            require(not any(directory.iterdir()), "the replacement primary mount received a backup file")
            require(archives()["storage_health"]["state"] == "unavailable",
                    "refused backup hid the primary storage outage")
            record["replacement_primary_mount_rejected"] = True
            require(not deliveries(), "briefly unavailable backup storage created an alert")
        finally:
            directory.rmdir()
            removed.rename(directory)
        until(covered, "return of storage did not restore coverage")

        record["checkpoint"] = "prolonged-outage"
        directory.rename(removed)
        directory.mkdir(mode=0o700)
        try:
            def delivered():
                items = deliveries()
                return len(items) == 1 and items[0]["state"] == "succeeded"
            until(delivered, "prolonged outage did not produce one durable successful delivery")
            facts = archives()
            require(facts["lost"] == 0 and facts["storage_health"]["alert_due"]
                    and facts["storage_health"].get("last_available_at"), "outage lost stored evidence")
            require(receipts() == [[event, "Application backup", None]], "unexpected outage receipt")

            record["checkpoint"] = "restart-with-outage"
            self.docker("restart", self.app_name)
            self.connect_app()
            self.api.request("POST", "/api/auth/login", credentials)

            def observed_unavailable():
                facts = archives()
                if facts["storage_health"]["state"] == "unavailable":
                    return facts["checked_at"]
                return None

            checked = until(observed_unavailable, "restarted observer did not confirm the continued outage")
            checked = datetime.fromisoformat(checked.replace("Z", "+00:00"))

            def evaluated_after_observation():
                notifications = self.api.request("GET", "/api/installation/health")["notifications"]
                at = notifications.get("last_condition_evaluation_at")
                return at and datetime.fromisoformat(at.replace("Z", "+00:00")) > checked

            until(evaluated_after_observation, "restarted worker did not evaluate the fresh outage observation")
            require(delivered() and len(receipts()) == 1, "restart repeated the outage notification")
        finally:
            directory.rmdir()
            removed.rename(directory)
        record["checkpoint"] = "recovery-of-coverage"
        until(covered, "verified coverage did not return after storage recovered")
        require(delivered() and len(receipts()) == 1, "storage recovery repeated the outage notification")
        record.update(brief_outage_silent=True, confirmed_outage_delivered_once=True,
                      deduplicated_after_restart=True, verified_coverage_restored=True)
        del record["checkpoint"]

    def offline_recovery_container_args(self):
        require(self.owned("container", self.app_name), "application ownership mismatch")
        return ("--name", self.app_name + "-recovery", "--network", "none",
            "--label", LABEL + "=" + self.owner, "--user", f"{os.getuid()}:{os.getgid()}",
            "--mount", f"type=bind,src={self.work},dst=/work", "--workdir", "/work",
            "--env", "HOME=/work", "--env", "TMPDIR=/work", "--env", "DEBIAN_UPDATER_DB_PATH=/work/servers.db",
            "--env", "DEBIAN_UPDATER_KNOWN_HOSTS=/work/known_hosts", "--entrypoint", "/work/webserver",
            self.image, "backup", "recover")

    def run_offline_recovery(self, *args):
        output = self.docker("run", "--rm", *self.offline_recovery_container_args(), *args)
        return json.loads(output)

    def qualify_offline_recovery_storage(self, snapshot, job_id):
        require(self.owned("container", self.app_name), "application ownership mismatch")
        with tempfile.TemporaryDirectory(dir=self.work, prefix="offline-storage-") as directory:
            copy = Path(directory)
            for name in ("webserver", "config.json", "known_hosts", "servers.db", "servers.db-wal",
                         "servers.db-shm", "servers.db.restore-recovery"):
                if (self.work / name).is_file():
                    shutil.copy2(self.work / name, copy / name)
            shutil.copytree(self.work / snapshot, copy / snapshot)
            extra_log = b"fixture APT evidence present only in the installed database"
            success = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            with closing(sqlite3.connect(copy / "servers.db")) as db, db:
                row = db.execute("SELECT log_next_sequence FROM jobs WHERE id=?", (job_id,)).fetchone()
                require(row is not None, "storage fixture lacks the live APT job")
                db.execute("INSERT INTO job_log_chunks(job_id, sequence, stream, data, created_at) VALUES (?, ?, ?, ?, ?)",
                           (job_id, row[0], "stdout", extra_log, success))
                db.execute("UPDATE jobs SET log_next_sequence=log_next_sequence+1, "
                           "log_source_bytes=log_source_bytes+? WHERE id=?", (len(extra_log), job_id))
                db.execute("UPDATE notification_delivery_health SET last_success_at=? WHERE id=1", (success,))

            # Use the same bounded tmpfs before and after deleting the pressure file.
            # The one-shot container can access only the copied installation.
            probe = """
import hashlib, json, os, pathlib, subprocess, sys
root = pathlib.Path('/work')
snap = sys.argv[1]
files = [root / name for name in ('servers.db', 'servers.db-wal', 'servers.db-shm',
         'known_hosts', 'servers.db.restore-recovery')]
files += sorted(path for path in (root / snap).iterdir() if path.is_file())
def evidence():
    return [hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else None for path in files]
def recover(*args):
    result = subprocess.run(['/work/webserver', 'backup', 'recover', *args], capture_output=True, timeout=30)
    return result.returncode, json.loads(result.stdout)
stats = os.statvfs('/offline-work')
assert os.stat('/offline-work').st_dev != root.stat().st_dev
assert 0 < stats.f_blocks * stats.f_frsize <= 32 * 1024 * 1024
before = evidence()
with open('/offline-work/pressure', 'xb') as pressure:
    os.posix_fallocate(pressure.fileno(), 0, stats.f_bavail * stats.f_frsize - 4 * 1024 * 1024)
inspect_code, inspection = recover('--inspect')
apply_code, blocked = recover('--apply', snap)
unchanged = before == evidence()
os.unlink('/offline-work/pressure')
retry_code, retried = recover('--apply', snap)
print(json.dumps([inspect_code, inspection, apply_code, blocked, unchanged, retry_code, retried]))
"""
            evidence = self.docker("run", "--rm", "--network", "none",
                "--label", LABEL + "=" + self.owner, "--user", f"{os.getuid()}:{os.getgid()}",
                "--mount", f"type=bind,src={copy},dst=/work", "--workdir", "/work",
                "--tmpfs", "/offline-work:rw,nosuid,nodev,size=32m,mode=1777",
                "--env", "HOME=/work", "--env", "TMPDIR=/offline-work", "--env", "DEBIAN_UPDATER_DB_PATH=/work/servers.db",
                "--env", "DEBIAN_UPDATER_KNOWN_HOSTS=/work/known_hosts", "--entrypoint", "/usr/bin/python3",
                self.image, "-c", probe, snapshot)
            inspect_code, inspection, apply_code, blocked, unchanged, retry_code, retried = json.loads(evidence)
            require(inspect_code == 0 and apply_code != 0 and unchanged
                    and all(point["recovery_required"] and point["blocker"] == "insufficient_storage"
                            and not point.get("applied") and not any(entry["ready"] for entry in point["sets"])
                            and any(v["state"] == "insufficient" and v["roles"] == ["preparation"] for v in point["storage"])
                            for point in (inspection, blocked)),
                    "low offline workspace did not preserve the installed files, evidence and recovery marker")
            require(retry_code == 0 and retried["applied"] == snapshot and not retried["recovery_required"]
                    and retried["sets"][0]["evidence_source"] == "live_database",
                    "freeing recovery workspace did not allow application of the same set from live evidence")
            with closing(sqlite3.connect(copy / "servers.db")) as db:
                require(db.execute("SELECT 1 FROM job_log_chunks WHERE job_id=? AND data=?", (job_id, extra_log)).fetchone()
                        and db.execute("SELECT last_success_at FROM notification_delivery_health WHERE id=1").fetchone() == (success,),
                        "offline retry discarded live APT or notification delivery evidence")

    def interrupt_offline_recovery(self, snapshot):
        (self.work / "arm-offline-recovery-crash").touch(exist_ok=False)
        recovery = self.app_name + "-recovery"
        self.docker("run", "-d", *self.offline_recovery_container_args(), "--apply", snapshot)
        require(self.owned("container", recovery), "recovery container ownership mismatch")
        try:
            until((self.work / "offline-recovery-db-installed").is_file,
                  "offline recovery did not reach the durable SQLite checkpoint")
            self.docker("kill", recovery)
            require(self.docker("inspect", "--format", "{{.State.ExitCode}}", recovery).strip() == "137",
                    "offline recovery process was not killed at its checkpoint")
        finally:
            require(self.owned("container", recovery), "recovery container ownership mismatch")
            self.docker("container", "rm", "-f", recovery)

    def kill_app(self):
        require(self.owned("container", self.app_name), "application ownership mismatch")
        self.docker("kill", self.app_name)
        require(self.docker("inspect", "--format", "{{.State.ExitCode}}", self.app_name).strip() == "137",
                "fixture process was not killed with SIGKILL")

    def stop_app(self):
        require(self.owned("container", self.app_name), "application ownership mismatch")
        self.docker("stop", "--timeout", "25", self.app_name)
        require(self.docker("inspect", "--format", "{{.State.Running}}", self.app_name).strip() == "false",
                "fixture process did not stop")

    def qualify(self):
        for user in ("root", "operator"):
            name = user + "-upgrade"
            with self.scenario(name) as record:
                self.fixture("reset")
                self.add_server(name, user)
                if user == "operator":
                    job_id = self.api.request("POST", "/api/sudoers/" + name, {"password": self.password})["job_id"]
                    job, _ = self.api.wait_job(job_id, lambda j: j["status"] in TERMINAL)
                    require(job["status"] == "succeeded", "production helper bootstrap failed")
                    self.target("rm", "/etc/sudoers.d/fixture-bootstrap")
                    self.target("visudo", "-cf", "/etc/sudoers.d/simplelinuxupdater")
                    self.target("sh", "-c", "test -x /usr/local/sbin/simplelinuxupdater-root-helper && test $(stat -c %U /usr/local/sbin/simplelinuxupdater-root-helper) = root")
                identity = self.start_update(name)
                self.api.request("POST", "/api/approve/" + name, {**identity, "approval_generation": identity["approval_generation"] + 100}, allowed=(409,))
                require(self.version() == "1.0", "stale approval mutated fixture")
                job = self.finish(name, identity)
                require(self.version() == "2.0", "fixture upgrade did not install version2")
                meta = json.loads(job["meta_json"])
                require(meta["approval_generation"] == identity["approval_generation"], "job lost the accepted approval generation")
                require(meta["application_postcheck_profile"]["id"] == "fixture", "job lost profile snapshot")
                require(meta["application_postcheck_results"][0]["passed"], "real HTTP postcheck failed")
                event, facts = self.audit(name)
                expected_actor = "account:" + str(self.identity["id"])
                require(job["actor"] == expected_actor and event["actor"] == expected_actor
                        and event["status"] == "success" and facts.get("account_id") == self.identity["id"]
                        and "personal_token_id" not in facts,
                        "job/audit lost the authenticated fixture cookie account identity or outcome")
                require(facts["upgrade_completed"] and facts["postchecks_passed"] and facts["approved_packages"] == [PACKAGE], "completion audit lacks operation facts")
                published, published_meta = self.audit(name, "approval.published")
                require(published_meta["job_id"] == identity["job_id"] and published_meta["approval_generation"] == identity["approval_generation"], "approval identity not audited")
                record.update(final_version="2.0", job_id=job["id"], approval=identity,
                    job_states=self.transitions[job["id"]], profile_revision=meta["application_postcheck_profile"]["revision"], audit_id=event["id"])

        with self.scenario("misconfigured-helper") as record:
            self.fixture("reset")
            self.add_server("bad-helper", "operator")
            self.target("chmod", "000", "/usr/local/sbin/simplelinuxupdater-root-helper")
            try:
                job_id = self.api.request("POST", "/api/update/bad-helper")["job_id"]
                job, _ = self.api.wait_job(job_id, lambda j: j["status"] in TERMINAL)
                require(job["status"] == "failed" and self.version() == "1.0", "bad helper allowed package mutation")
                record.update(job_id=job_id, error_class=job["error_class"], final_version=self.version())
            finally: self.target("chmod", "755", "/usr/local/sbin/simplelinuxupdater-root-helper")

        with self.scenario("apt-lock") as record:
            self.fixture("reset")
            self.add_server("locked")
            self.docker("exec", "-d", self.container, "python3", "/usr/local/lib/slu-target.py", "lock")
            self.wait_file("/run/slu-lock-held")
            try:
                job_id = self.api.request("POST", "/api/update/locked")["job_id"]
                job, _ = self.api.wait_job(job_id, lambda j: j["status"] in TERMINAL)
                require(job["status"] == "failed" and self.version() == "1.0", "APT lock did not block mutation")
                _, facts = self.audit("locked")
                require(facts["precheck_failed"] == "apt_locks", "wrong precheck failure")
                record.update(job_id=job_id, failed_check=facts["precheck_failed"], final_version=self.version())
            finally:
                self.target("pkill", "-f", "^python3 /usr/local/lib/slu-target.py lock$")

        with self.scenario("plan-drift-and-obsolete-approval") as record:
            self.fixture("reset")
            self.add_server("drift")
            old = self.start_update("drift")
            self.fixture("publish", "3.0")
            self.target("apt-get", "update")
            self.api.request("POST", "/api/approve/drift", old)
            end = time.monotonic() + 30
            while time.monotonic() < end:
                status = self.api.server("drift")
                if status["status"] == "pending_approval" and status["approval_generation"] > old["approval_generation"]: break
                time.sleep(.1)
            require(status["approval_generation"] > old["approval_generation"], "changed plan did not require fresh approval")
            self.api.request("POST", "/api/approve/drift", old, allowed=(409,))
            require(self.version() == "1.0", "obsolete approval changed package")
            fresh = {"job_id": old["job_id"], "approval_generation": status["approval_generation"]}
            self.finish("drift", fresh)
            require(self.version() == "3.0", "refreshed approved candidate not installed")
            record.update(previous_generation=old["approval_generation"], accepted_generation=fresh["approval_generation"], final_version="3.0")

        with self.scenario("ssh-disconnect-during-mutation-and-repair") as record:
            self.fixture("reset")
            self.add_server("disconnect")
            identity = self.start_update("disconnect")
            self.target("touch", "/run/slu-hold-mutation")
            self.api.request("POST", "/api/approve/disconnect", identity)
            self.wait_file("/run/slu-mutation-started")
            self.fixture("drop-ssh")
            job, _ = self.api.wait_job(identity["job_id"], lambda j: j["status"] in TERMINAL)
            require(job["status"] == "failed" and job["error_class"] == "reconciliation_required", "transport loss did not require reconciliation")
            self.api.request("POST", "/api/update/disconnect", allowed=(409,))
            self.target("rm", "/run/slu-hold-mutation")
            self.target("sh", "-c", "for i in $(seq 1 100); do fuser /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/cache/apt/archives/lock /var/lib/apt/lists/lock >/dev/null 2>&1 || exit 0; sleep .1; done; exit 1")
            repair_id = self.api.request("POST", "/api/repair/disconnect",
                                         {"confirm": True, "job_id": identity["job_id"]})["job_id"]
            repaired, _ = self.api.wait_job(repair_id, lambda j: j["status"] in TERMINAL)
            require(repaired["status"] == "succeeded", "controlled repair failed: " + str(repaired))
            require(self.target("dpkg", "--audit").strip() == "" and self.version() == "2.0", "repair did not reconcile dpkg")
            _, facts = self.audit("disconnect")
            require(facts["apt_upgrade_attempts_used"] == 1, "mutation replayed after unknown outcome")
            attempts = self.target("cat", "/var/lib/slu-fixture/configure-attempts").splitlines()
            require(len(attempts) <= 2, "unexpected repeated package configuration")
            record.update(error_class=job["error_class"], mutation_attempts=facts["apt_upgrade_attempts_used"], repair_job_id=repair_id, final_version=self.version())

        with self.scenario("batch-app-interruption-during-mutation-and-repair") as record:
            self.qualify_batch_interruption(record)

        with self.scenario("changed-host-key") as record:
            self.fixture("reset")
            self.add_server("changed-key")
            self.target("sh", "-c", "rm /etc/ssh/ssh_host_*; ssh-keygen -A >/dev/null")
            require(self.owned("container", self.container), "target ownership mismatch")
            self.docker("kill", "--signal", "HUP", self.container)
            time.sleep(.3)
            scan = self.api.request("POST", "/api/hostkeys/scan", {"host": self.ssh_host, "port": 22})
            require(scan["fingerprint_sha256"] != self.original_fingerprint and not scan["already_trusted"], "host key rotation was not observed")
            job_id = self.api.request("POST", "/api/update/changed-key")["job_id"]
            job, _ = self.api.wait_job(job_id, lambda j: j["status"] in TERMINAL)
            require(job["status"] == "failed" and self.version() == "1.0", "changed host key allowed mutation")
            logs = (job["logs_text"] + self.api.server("changed-key")["logs"]).lower()
            require(any(term in logs for term in ("host key", "hostkey", "knownhosts", "fingerprint mismatch")), "failure did not identify host trust: " + logs)
            record.update(previous_fingerprint=self.original_fingerprint, rejected_fingerprint=scan["fingerprint_sha256"], final_version=self.version(), error_class=job["error_class"])

        with self.scenario(RESTORE_CRASH) as record:
            try:
                self.qualify_restore_crash(record)
            except (RuntimeError, OSError, ValueError, sqlite3.Error, subprocess.SubprocessError) as error:
                # Subprocess and HTTP errors can embed fixture output. Publish only
                # the failing checkpoint and exception type for this scenario.
                raise AssertionError(f"fixture operation failed ({type(error).__name__})") from None
        with self.scenario(RESTORE_ISOLATION) as record:
            try:
                self.qualify_restore_isolation(record)
            except (RuntimeError, OSError, ValueError, sqlite3.Error, subprocess.SubprocessError) as error:
                raise AssertionError(f"fixture operation failed ({type(error).__name__})") from None
        with self.scenario(BACKUP_STORAGE_OUTAGE) as record:
            try:
                self.qualify_backup_storage_outage(record)
            except (RuntimeError, OSError, ValueError, sqlite3.Error, subprocess.SubprocessError) as error:
                raise AssertionError(f"fixture operation failed ({type(error).__name__})") from None
        with self.scenario(RESTORE_APT_VALIDATION) as record:
            try:
                self.qualify_cold_restore_apt_validation(record)
            except (RuntimeError, OSError, ValueError, sqlite3.Error, subprocess.SubprocessError) as error:
                raise AssertionError(f"fixture operation failed ({type(error).__name__})") from None

        self.records.extend([
            {"scenario": "systemd-active", "status": "not_executed", "reason": "Container has no systemd PID1; no fake systemctl is installed. Use the VM harness."},
            {"scenario": "controlled-reboot", "status": "not_executed", "reason": "Docker shares host uptime; container restart is not a reboot proof. Use vm-reboot.py."},
            {"scenario": "official-provenance", "status": "not_executed", "reason": "Local fixture repository is deliberately not official; this suite does not qualify distribution provenance."},
        ])

    def redact_text(self, text):
        """Mask the primary credential before processing optional extra secrets."""
        redacted = text.replace(self.password, "[REDACTED]")
        redacted = redacted.replace(json.dumps(self.password)[1:-1], "[REDACTED]")
        for secret in sorted(set(self.redactions), key=len, reverse=True):
            if secret:
                # Apply the same primary masking to overlapping extra secrets.
                masked_secret = secret.replace(self.password, "[REDACTED]")
                masked_secret = masked_secret.replace(json.dumps(self.password)[1:-1], "[REDACTED]")
                # Errors can contain an already JSON-encoded diagnostic.
                for text_form in (masked_secret, json.dumps(masked_secret)[1:-1]):
                    redacted = redacted.replace(text_form, "[REDACTED]")
        return redacted

    def redact_evidence(self, value):
        """Redact structured report values before JSON encoding."""
        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, dict):
            return {key: self.redact_evidence(item) for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [self.redact_evidence(item) for item in value]
        return value

    def cleanup(self):
        try:
            if self.output:
                self.output.mkdir(parents=True, exist_ok=True)
                if self.owned("container", self.app_name):
                    text = self.redact_text(self.docker("logs", self.app_name))[-200000:]
                    (self.output / "app.log").write_text(text)
        except RuntimeError as error:
            if "no such" not in str(error).lower(): self.cleanup_errors.append(str(error))
        except Exception as error:
            self.cleanup_errors.append(str(error))
        # Inspect names even if a create command failed after the daemon created the
        # resource, or SIGTERM arrived before its return value was assigned.
        for kind, name in (("container", self.app_name + "-cold"),
                           ("container", self.name + "-apt-ok"), ("container", self.name + "-apt-bad"),
                           ("container", self.app_name + "-recovery"), ("container", self.app_name),
                           ("container", self.name), ("network", self.network), ("image", self.image)):
            try:
                require(self.owned(kind, name), f"refusing cleanup of unowned {kind}")
                self.docker(kind, "rm", *(["-f"] if kind in ("container", "image") else []), name)
                self.owned(kind, name)
                raise AssertionError(f"{kind} remained after cleanup")
            except RuntimeError as error:
                message = str(error).lower()
                if "no such" not in message and f"network {name} not found" not in message:
                    self.cleanup_errors.append(str(error))
            except Exception as error: self.cleanup_errors.append(str(error))
        try: shutil.rmtree(self.work)
        except OSError as error: self.cleanup_errors.append(str(error))
        if self.secondary_work is not None:
            try: shutil.rmtree(self.secondary_work)
            except OSError as error: self.cleanup_errors.append(str(error))

    def report(self):
        recorded = {record["scenario"] for record in self.records}
        for name in SCENARIOS:
            if name not in recorded:
                self.records.append({"scenario": name, "status": "not_executed", "reason": "Earlier harness/scenario failure prevented execution"})
        report = {"schema_version": 1, "distribution": self.distro, "base_image": IMAGES[self.distro],
            "bootstrap_packages": getattr(self, "bootstrap_versions", []),
            "duration_seconds": round(time.monotonic() - self.started, 3),
            "scenarios": self.records, "cleanup": {"status": "failed" if self.cleanup_errors else "passed", "errors": self.cleanup_errors}}
        text = json.dumps(self.redact_evidence(report), indent=2)
        self.output.mkdir(parents=True, exist_ok=True)
        (self.output / "report.json").write_text(text + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--distro", required=True, choices=sorted(IMAGES))
    parser.add_argument("--output", type=Path, default=REPO / ".tmp-ssh-apt")
    args = parser.parse_args()
    # Output never becomes a mount or a target. Private fixtures are always freshly allocated.
    harness = Harness(args.distro, args.output.resolve())
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    try:
        binary = harness.work / "webserver"
        architecture = harness.docker("version", "--format", "{{.Server.Arch}}").strip()
        require(architecture in ("amd64", "arm64"), "unsupported local Docker architecture")
        build_env = {**os.environ, "CGO_ENABLED": "0", "GOOS": "linux", "GOARCH": architecture}
        overlay = qualification_overlay(harness.work)
        command(["go", "build", "-overlay", str(overlay), "-o", str(binary), "."], timeout=240, env=build_env, cwd=REPO)
        harness.start(binary)
        harness.qualify()
    except BaseException as error:
        harness.records.append({"scenario": "harness", "status": "failed", "error": str(error) or type(error).__name__})
    finally:
        harness.cleanup()
        harness.report()
    require(not harness.cleanup_errors and not any(r["status"] == "failed" for r in harness.records),
            "qualification failed; see redacted report.json")


if __name__ == "__main__": main()
