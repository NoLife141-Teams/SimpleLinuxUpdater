package updates

import (
	"context"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"sync"
	"time"

	"debian-updater/internal/deferrals"
	"debian-updater/internal/jobs"
	"debian-updater/internal/postchecks"
	runtimepkg "debian-updater/internal/runtime"
	"debian-updater/internal/servers"
)

type Service struct {
	deps ServiceDeps
}

func NewService(deps ServiceDeps) *Service {
	deps = deps.withDefaults()
	return &Service{deps: deps}
}

func (s *Service) EnsureDeps() ServiceDeps {
	if s == nil {
		return ServiceDeps{}.withDefaults()
	}
	return s.deps.withDefaults()
}

// RefreshServerFacts opens one bounded read-only Host Maintenance Session,
// captures the current host health facts, and persists the accepted observation.
func (s *Service) RefreshServerFacts(ctx context.Context, server servers.Server, dialOperation string) (ServerFactsRecord, error) {
	deps := s.EnsureDeps()
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(dialOperation) == "" {
		dialOperation = "facts_refresh.ssh_dial"
	}
	session, err := deps.HostMaintenanceSessions.Open(ctx, HostMaintenanceSessionRequest{
		Server:         server,
		RetryPolicy:    RetryPolicy{MaxAttempts: 1},
		DialOperation:  dialOperation,
		CommandTimeout: deps.LoadCommandTimeout(),
	})
	if err != nil {
		return ServerFactsRecord{}, err
	}
	defer func() { _ = session.Close() }()
	record := session.CollectServerFacts(ctx)
	if err := ctx.Err(); err != nil {
		return ServerFactsRecord{}, err
	}
	if err := deps.SaveServerFacts(record); err != nil {
		return ServerFactsRecord{}, err
	}
	return record, nil
}

func (d ServiceDeps) withDefaults() ServiceDeps {
	if d.LoadPackageDeferrals == nil {
		d.LoadPackageDeferrals = func(servers.Server, string) (deferrals.Snapshot, error) { return deferrals.Snapshot{}, nil }
	}
	if d.Now == nil {
		d.Now = func() time.Time { return time.Now().UTC() }
	}
	if d.StartJobRunner == nil {
		d.StartJobRunner = func(_ string, run func()) {
			if run != nil {
				go run()
			}
		}
	}
	if d.JobTimestampNow == nil {
		d.JobTimestampNow = func() string { return jobs.FormatTimestamp(time.Now().UTC()) }
	}
	if d.LoadCommandTimeout == nil {
		d.LoadCommandTimeout = func() time.Duration { return DefaultSSHCommandTimeout }
	}
	if d.LoadPostUpdateCheckConfig == nil {
		d.LoadPostUpdateCheckConfig = func() PostUpdateCheckConfig {
			return PostUpdateCheckConfig{Enabled: true, BlockOnAptHealth: true, BlockOnFailedUnits: true, RebootRequiredWarning: true}
		}
	}
	if d.LoadApplicationPostchecks == nil {
		d.LoadApplicationPostchecks = func(servers.Server) (*postchecks.Snapshot, error) { return nil, nil }
	}
	if d.LoadScheduledJobBehavior == nil {
		d.LoadScheduledJobBehavior = func(string) ScheduledJobBehavior { return ScheduledJobBehavior{ApprovalTimeout: 30 * time.Minute} }
	}
	if d.WaitForApprovalPollContext == nil {
		if d.WaitForApprovalPoll != nil {
			poll := d.WaitForApprovalPoll
			d.WaitForApprovalPollContext = func(ctx context.Context) error {
				if ctx == nil {
					ctx = context.Background()
				}
				if err := ctx.Err(); err != nil {
					return err
				}
				poll()
				return ctx.Err()
			}
		} else {
			d.WaitForApprovalPollContext = func(ctx context.Context) error {
				if ctx == nil {
					ctx = context.Background()
				}
				timer := time.NewTimer(ApprovalPollInterval)
				defer timer.Stop()
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-timer.C:
					return nil
				}
			}
		}
	}
	if d.WaitForApprovalPoll == nil {
		d.WaitForApprovalPoll = func() { time.Sleep(ApprovalPollInterval) }
	}
	if d.SleepContext == nil {
		if d.Sleep != nil {
			sleep := d.Sleep
			d.SleepContext = func(ctx context.Context, delay time.Duration) error {
				if ctx == nil {
					ctx = context.Background()
				}
				if err := ctx.Err(); err != nil {
					return err
				}
				done := make(chan struct{})
				go func() {
					sleep(delay)
					close(done)
				}()
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-done:
					return ctx.Err()
				}
			}
		} else {
			d.SleepContext = func(ctx context.Context, delay time.Duration) error {
				if ctx == nil {
					ctx = context.Background()
				}
				timer := time.NewTimer(delay)
				defer timer.Stop()
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-timer.C:
					return nil
				}
			}
		}
	}
	if d.Sleep == nil {
		d.Sleep = time.Sleep
	}
	if d.HostMaintenanceSessions == nil {
		d.HostMaintenanceSessions = hostMaintenanceUnavailableFactory()
	}
	if d.VulnerabilityScanner == nil {
		d.VulnerabilityScanner = unavailableVulnerabilityScanner{}
	}
	if d.IsPostcheckFailureBlocking == nil {
		d.IsPostcheckFailureBlocking = func(string, PostUpdateCheckConfig) bool { return true }
	}
	if d.SummarizeUnitNames == nil {
		d.SummarizeUnitNames = SummarizeUnitNames
	}
	if d.Logf == nil {
		d.Logf = func(string, ...any) {}
	}
	return d
}

type withActorRunner struct {
	remediationPreparation RemediationPreparation
	publishRemediationPlan func(*servers.ServerStatus, RemediationPreparation) error
	remediationInventory   []servers.PendingUpdate
	remediationDistro      string

	service    *Service
	server     servers.Server
	actor      string
	clientIP   string
	policy     RetryPolicy
	jobID      string
	jobKind    string
	jobPhase   string
	startedAt  time.Time
	approvedAt time.Time

	// SSH calls the host-key verifier from its key exchange goroutine, including on rekey.
	hostKeyMu          sync.Mutex
	hostKeyFingerprint string
	expectedHostKey    string

	automaticApproval        bool
	approvalGeneration       uint64
	approvalScope            string
	approvalConfirmRemovals  bool
	approvedPackages         []string
	upgradePlan              servers.UpgradePlan
	deferralBlockReason      string
	deferralObservedRevision string

	session        HostMaintenanceSession
	maintenanceCtx context.Context

	commandTimeout time.Duration

	sshDialAttempts        int
	aptUpdateAttempts      int
	listUpgradableAttempts int
	aptUpgradeAttempts     int
	commandAttempts        int

	retryExhausted       bool
	lastErrClass         string
	auditOutcomeOverride string

	prechecksPassed bool
	precheckFailed  string
	precheckResults []PrecheckResult

	applicationProfile *postchecks.Snapshot
	applicationResults []postchecks.Result
	postchecksEnabled  bool
	postchecksPassed   bool
	postcheckFailed    string
	postcheckWarnings  int
	postcheckResults   []PrecheckResult
	upgradeCompleted   bool

	preUpdateFailedUnits []string
	retryLogFormats      map[string]string
}

const (
	liveCommandLogFlushInterval = 250 * time.Millisecond
	liveCommandLogFlushBytes    = 16 * 1024
)

type liveCommandLogSink struct {
	mu         sync.Mutex
	runner     *withActorRunner
	pending    []HostCommandOutput
	pendingLen int
	lastFlush  time.Time
	hasFlushed bool
	received   bool
	timer      *time.Timer
}

func newLiveCommandLogSink(runner *withActorRunner) *liveCommandLogSink {
	return &liveCommandLogSink{runner: runner}
}

func (s *liveCommandLogSink) Handle(output HostCommandOutput) {
	if s == nil || s.runner == nil || output.Data == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.received {
		output.Data = "\n" + output.Data
		s.received = true
	}
	if len(s.pending) > 0 && s.pending[len(s.pending)-1].Stream == output.Stream {
		s.pending[len(s.pending)-1].Data += output.Data
	} else {
		s.pending = append(s.pending, output)
	}
	s.pendingLen += len(output.Data)
	now := s.runner.deps().Now()
	if !s.hasFlushed || now.Sub(s.lastFlush) >= liveCommandLogFlushInterval || s.pendingLen >= liveCommandLogFlushBytes {
		s.stopTimerLocked()
		s.flushLocked(now)
		return
	}
	s.scheduleFlushLocked(liveCommandLogFlushInterval - now.Sub(s.lastFlush))
}

func (s *liveCommandLogSink) Flush() {
	if s == nil || s.runner == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopTimerLocked()
	s.flushLocked(s.runner.deps().Now())
}

func (s *liveCommandLogSink) Received() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.received
}

func (s *liveCommandLogSink) scheduleFlushLocked(delay time.Duration) {
	if s.timer != nil {
		return
	}
	if delay < 0 {
		delay = 0
	}
	s.timer = time.AfterFunc(delay, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.timer = nil
		s.flushLocked(s.runner.deps().Now())
	})
}

func (s *liveCommandLogSink) stopTimerLocked() {
	if s.timer == nil {
		return
	}
	s.timer.Stop()
	s.timer = nil
}

func (s *liveCommandLogSink) flushLocked(now time.Time) {
	if len(s.pending) == 0 {
		return
	}
	s.runner.appendLiveStatusLogs(s.pending)
	s.pending = nil
	s.pendingLen = 0
	s.lastFlush = now
	s.hasFlushed = true
}

func (r *withActorRunner) deps() ServiceDeps {
	if r != nil && r.service != nil {
		return r.service.EnsureDeps()
	}
	return ServiceDeps{}.withDefaults()
}

func (r *withActorRunner) maintenanceContext() context.Context {
	if r != nil && r.maintenanceCtx != nil {
		return r.maintenanceCtx
	}
	return context.Background()
}

func (r *withActorRunner) currentJobManager() *jobs.Manager {
	return r.deps().CurrentJobManager()
}

func (r *withActorRunner) withStatus(update func(*servers.ServerStatus)) bool {
	deps := r.deps()
	if deps.ServerState == nil {
		return false
	}
	deps.ServerState.Lock()
	status := deps.ServerState.StatusMap()[r.server.Name]
	if status == nil || status.JobID != r.jobID {
		deps.ServerState.Unlock()
		return false
	}
	previousGeneration := status.ApprovalGeneration
	previousLogs := status.Logs
	snapshot := servers.CloneServerStatus(status)
	update(snapshot)
	updatedLogs := snapshot.Logs
	snapshot.Logs = BoundStatusLogs(snapshot.Logs)
	if snapshot.Status == "pending_approval" {
		if err := r.commitPendingApproval(snapshot, previousLogs, updatedLogs); err != nil {
			deps.ServerState.Unlock()
			r.lastErrClass = "persistence"
			deps.Logf("failed to persist pending approval for job %q: %v", r.jobID, err)
			r.setErrorLogs(r.currentLogs() + fmt.Sprintf("\nUnable to persist pending approval; update aborted before approval or package mutation: %v", err))
			return false
		}
		*status = *snapshot
		deps.ServerState.Unlock()
		r.approvalGeneration = snapshot.ApprovalGeneration
		if snapshot.ApprovalGeneration != previousGeneration && !r.automaticApproval && r.jobID != "" && deps.AuditWithActor != nil {
			deps.AuditWithActor(r.actor, "", "approval.published", "server", r.server.Name, "success", "Update approval published", map[string]any{"job_id": r.jobID, "approval_generation": snapshot.ApprovalGeneration})
		}
		return true
	}
	*status = *snapshot
	deps.ServerState.Unlock()
	r.syncJobFromStatus(snapshot, previousLogs, updatedLogs)
	return true
}

func (r *withActorRunner) appendStatusLog(line string) {
	_ = r.withStatus(func(status *servers.ServerStatus) {
		status.Logs += line
	})
}

func (r *withActorRunner) appendLiveStatusLogs(outputs []HostCommandOutput) {
	if len(outputs) == 0 {
		return
	}
	var combined strings.Builder
	fragments := make([]jobs.LogFragment, 0, len(outputs))
	for _, output := range outputs {
		if output.Data == "" {
			continue
		}
		combined.WriteString(output.Data)
		fragments = append(fragments, jobs.LogFragment{Stream: string(output.Stream), Data: output.Data})
	}
	if len(fragments) == 0 {
		return
	}
	line := combined.String()
	deps := r.deps()
	if deps.ServerState == nil {
		return
	}
	deps.ServerState.Lock()
	status := deps.ServerState.StatusMap()[r.server.Name]
	if status == nil || status.JobID != r.jobID {
		deps.ServerState.Unlock()
		return
	}
	status.Logs = BoundStatusLogs(status.Logs + line)
	deps.ServerState.Unlock()

	jm := r.currentJobManager()
	if jm == nil || strings.TrimSpace(r.jobID) == "" {
		return
	}
	if _, err := jm.AppendActiveLogFragments(r.jobID, fragments); err != nil {
		deps.Logf("failed to append live logs to job %q: %v", r.jobID, err)
	}
}

func (r *withActorRunner) setErrorLogs(logs string) {
	_ = r.withStatus(func(status *servers.ServerStatus) {
		status.Status = "error"
		status.Logs = logs
	})
}

func (r *withActorRunner) setSudoPolicyErrorLogs(logs string) {
	r.lastErrClass = "sudo_policy"
	_ = r.withStatus(func(status *servers.ServerStatus) {
		status.Status = runtimepkg.StatusError
		status.Logs = logs + "\nPasswordless APT access is missing or outdated. Click Enable apt for this server, enter the host's sudo password, wait for it to succeed, then retry the update."
	})
}

func (r *withActorRunner) setCommandErrorLogs(logs string, err error) {
	var reconciliation interface{ RequiresReconciliation() bool }
	if r.jobKind == jobs.KindAptRepair || (errors.As(err, &reconciliation) && reconciliation.RequiresReconciliation()) {
		r.setReconciliationRequired(logs)
		return
	}
	if !strings.EqualFold(strings.TrimSpace(r.server.User), "root") && IsSudoPolicyError(logs+"\n"+err.Error()) {
		r.setSudoPolicyErrorLogs(logs)
		return
	}
	r.setErrorLogs(logs)
}

func (r *withActorRunner) setReconciliationRequired(logs string) {
	r.lastErrClass = "reconciliation_required"
	_ = r.withStatus(func(status *servers.ServerStatus) {
		status.APTReconciliationPending = true
		status.APTReconciliationJobID = r.jobID
		status.Status = runtimepkg.StatusNeedsReconciliation
		status.Logs = logs + "\nAPT outcome requires reconciliation before another package mutation."
	})
}

func (r *withActorRunner) currentLogs() string {
	deps := r.deps()
	if deps.ServerState == nil {
		return ""
	}
	return deps.ServerState.CurrentStatusLogs(r.server.Name)
}

func (r *withActorRunner) interruptForShutdown(summary string) {
	if r == nil {
		return
	}
	if strings.TrimSpace(summary) == "" {
		summary = "Maintenance interrupted by application shutdown"
	}
	r.lastErrClass = "interrupted"
	r.auditOutcomeOverride = "interrupted"
	r.jobPhase = jobs.PhaseComplete
	logs := r.currentLogs()
	if strings.TrimSpace(logs) != "" {
		logs += "\n"
	}
	logs += summary

	deps := r.deps()
	if deps.ServerState != nil {
		deps.ServerState.Lock()
		if status := deps.ServerState.StatusMap()[r.server.Name]; status != nil {
			status.Status = runtimepkg.StatusIdle
			status.ApprovalScope = ""
			status.ApprovalConfirmRemovals = false
			status.Upgradable = nil
			status.PendingUpdates = nil
			status.UpgradePlan = servers.UpgradePlan{}
			status.Logs = logs
		}
		deps.ServerState.Unlock()
	}

	if jm := deps.CurrentJobManager(); jm != nil && strings.TrimSpace(r.jobID) != "" {
		jobStatus := jobs.StatusInterrupted
		phase := jobs.PhaseComplete
		errorClass := "interrupted"
		if err := jm.Transition(r.jobID, jobs.Intent{
			Status:     &jobStatus,
			Phase:      &phase,
			Summary:    &summary,
			AppendLog:  "\n" + summary,
			ErrorClass: &errorClass,
		}); err != nil {
			deps.Logf("failed to mark job %q interrupted during application shutdown: %v", r.jobID, err)
		}
	}
}

func (r *withActorRunner) handleShutdownCancellation(err error, summary string) bool {
	if !errors.Is(err, context.Canceled) {
		return false
	}
	var reconciliation interface{ RequiresReconciliation() bool }
	if errors.As(err, &reconciliation) && reconciliation.RequiresReconciliation() {
		return false
	}
	r.interruptForShutdown(summary)
	return true
}

func (r *withActorRunner) setJobPhase(phase string) {
	r.jobPhase = strings.TrimSpace(phase)
	if jm := r.currentJobManager(); jm != nil && strings.TrimSpace(r.jobID) != "" && r.jobPhase != "" {
		if err := jm.Transition(r.jobID, jobs.Intent{Phase: &r.jobPhase}); err != nil {
			r.deps().Logf("failed to update job %q phase to %q: %v", r.jobID, r.jobPhase, err)
		}
	}
}

func (r *withActorRunner) requireMutationPhase(phase string) bool {
	phase = strings.TrimSpace(phase)
	var err error
	if jm := r.currentJobManager(); jm != nil && strings.TrimSpace(r.jobID) != "" && phase != "" {
		status := jobs.StatusRunning
		intent := jobs.Intent{Status: &status, Phase: &phase}
		r.hostKeyMu.Lock()
		fingerprint := r.hostKeyFingerprint
		if fingerprint != "" {
			r.expectedHostKey = fingerprint
			intent.APTMutationHostKey = &fingerprint
		}
		r.hostKeyMu.Unlock()
		var committed bool
		committed, err = jm.TransitionActive(r.jobID, intent)
		if err == nil && !committed {
			err = jobs.ErrTransitionConflict
		}
	} else {
		r.jobPhase = phase
	}
	if err != nil {
		r.deps().Logf("failed to persist job %q APT mutation phase %q: %v", r.jobID, phase, err)
		r.lastErrClass = "persistence"
		logs := r.currentLogs() + fmt.Sprintf("\nUnable to persist the APT mutation phase; command aborted before execution: %v", err)
		r.setCommandErrorLogs(logs, err)
		return false
	}
	r.jobPhase = phase
	return true
}

func (r *withActorRunner) syncJobFromStatus(snapshot *servers.ServerStatus, previousLogs, updatedLogs string) {
	if snapshot == nil {
		return
	}
	jm := r.currentJobManager()
	if jm == nil || strings.TrimSpace(r.jobID) == "" {
		return
	}
	timestamp := ""
	if runtimepkg.ServerStatusFinishesJob(snapshot.Status) {
		timestamp = r.deps().JobTimestampNow()
	}
	update := runtimepkg.JobTransitionIntentFromServerStatus(snapshot.Status, runtimepkg.ServerStatusJobUpdateOptions{
		Logs:           snapshot.Logs,
		LastErrorClass: r.lastErrClass,
		CurrentPhase:   r.jobPhase,
		Timestamp:      timestamp,
	})

	// Live status holds only a bounded preview. Persist additive changes as
	// fragments so phase/status publication cannot replace the full job log.
	if strings.HasPrefix(updatedLogs, previousLogs) {
		update.LogsText = nil
		update.AppendLog = strings.TrimPrefix(updatedLogs, previousLogs)
	} else {
		update.LogsText = &updatedLogs
	}

	if _, err := jm.TransitionActive(r.jobID, update); err != nil {
		r.deps().Logf("failed to sync job %q from status %q: %v", r.jobID, snapshot.Status, err)
	}
}

func (r *withActorRunner) markErrorClass(err error) {
	var classified interface{ Transient() bool }
	if errors.As(err, &classified) && classified.Transient() {
		r.lastErrClass = "transient"
		return
	}
	if IsRetryableError(err) {
		r.lastErrClass = "transient"
		r.retryExhausted = true
		return
	}
	r.lastErrClass = "permanent"
}

func (r *withActorRunner) setupSSH(dialOpName string) bool {
	deps := r.deps()
	if r.retryLogFormats == nil {
		r.retryLogFormats = map[string]string{}
	}
	r.retryLogFormats[dialOpName] = "\nSSH dial attempt %d/%d failed: %v; retrying in %s"
	var verifyHostKey func(string) error
	var recordHostKey func(string)
	switch r.jobKind {
	case jobs.KindUpdate, jobs.KindAutoremove, jobs.KindAptRepair:
		r.hostKeyMu.Lock()
		r.hostKeyFingerprint = ""
		r.hostKeyMu.Unlock()
		verifyHostKey = func(fingerprint string) error {
			r.hostKeyMu.Lock()
			defer r.hostKeyMu.Unlock()
			if r.expectedHostKey != "" && r.expectedHostKey != fingerprint {
				return errors.New("SSH host key differs from the key confirmed for APT maintenance. Verify the original host independently before confirming a key in the repair dialog")
			}
			return nil
		}
		recordHostKey = func(fingerprint string) {
			r.hostKeyMu.Lock()
			defer r.hostKeyMu.Unlock()
			r.hostKeyFingerprint = fingerprint
		}
	}
	session, err := deps.HostMaintenanceSessions.Open(r.maintenanceContext(), HostMaintenanceSessionRequest{
		Server:             r.server,
		RetryPolicy:        r.policy,
		DialOperation:      dialOpName,
		CommandTimeout:     r.commandTimeout,
		OnRetry:            r.onHostRetry,
		VerifyHostKey:      verifyHostKey,
		OnConnectedHostKey: recordHostKey,
		PackageMaintenance: r.jobKind == jobs.KindUpdate || r.jobKind == jobs.KindAutoremove,
	})
	if err != nil {
		var sessionErr *HostMaintenanceError
		if errors.As(err, &sessionErr) {
			r.sshDialAttempts += sessionErr.Attempts
		}
		if r.handleShutdownCancellation(err, "Maintenance interrupted while establishing SSH connectivity.") {
			return false
		}
		r.markErrorClass(err)
		switch HostMaintenanceErrorStageOf(err) {
		case HostMaintenanceStageAuth:
			r.setCommandErrorLogs(fmt.Sprintf("Auth setup failed: %v", err), err)
		case HostMaintenanceStageHostKey:
			r.setCommandErrorLogs(fmt.Sprintf("Host key verification setup failed: %v", err), err)
		default:
			r.setCommandErrorLogs(fmt.Sprintf("SSH connection failed: %v", err), err)
		}
		return false
	}
	r.session = session
	r.hostKeyMu.Lock()
	verified := r.expectedHostKey == "" || r.hostKeyFingerprint == r.expectedHostKey
	r.hostKeyMu.Unlock()
	if !verified {
		r.setReconciliationRequired("The SSH host key could not be verified for this repair.")
		r.closeSession()
		return false
	}
	r.maintenanceCtx = maintenanceContextForSession(session)
	r.sshDialAttempts += session.Stats().DialAttempts
	return true
}

func (r *withActorRunner) onHostRetry(event HostRetryEvent) {
	format := r.retryLogFormats[event.Operation]
	if format == "" {
		format = "\n%s attempt %d/%d failed: %v; retrying in %s"
		r.appendStatusLog(fmt.Sprintf(format, event.Operation, event.Attempt, event.MaxAttempts, event.Err, event.Wait.Round(time.Millisecond)))
		return
	}
	r.appendStatusLog(fmt.Sprintf(format, event.Attempt, event.MaxAttempts, event.Err, event.Wait.Round(time.Millisecond)))
}

func (r *withActorRunner) closeSession() {
	if r == nil || r.session == nil {
		return
	}
	_ = r.session.Close()
	r.session = nil
}

func (s *Service) runWithActorShared(
	server servers.Server,
	actor, clientIP string,
	jobID, jobKind string,
	policy RetryPolicy,
	auditAction string,
	initStatus func(*servers.ServerStatus, RetryPolicy),
	auditMeta func(*withActorRunner, string) map[string]any,
	outcomeForStatus func(string) string,
	dialOpName, expectedHostKey string,
	runSteps func(*withActorRunner),
) {
	deps := s.EnsureDeps()
	runner := &withActorRunner{
		service:         s,
		server:          server,
		actor:           actor,
		clientIP:        clientIP,
		policy:          policy,
		jobID:           strings.TrimSpace(jobID),
		jobKind:         strings.TrimSpace(jobKind),
		expectedHostKey: expectedHostKey,
		commandTimeout:  deps.LoadCommandTimeout(),
		lastErrClass:    "none",
		startedAt:       deps.Now(),
	}
	if deps.ServerState != nil {
		generation, accepted := deps.ServerState.BeginActionRunner(server.Name, runner.jobID)
		if !accepted && deps.ServerState.CurrentStatusSnapshot(server.Name) != nil {
			return
		}
		defer deps.ServerState.FinishActionRunner(server.Name, runner.jobID, generation)
	}
	auditHandled := false
	if auditMeta == nil {
		auditMeta = func(*withActorRunner, string) map[string]any { return map[string]any{} }
	}
	if outcomeForStatus == nil {
		outcomeForStatus = UpdateCompletionOutcome
	}

	defer func() {
		if auditHandled {
			return
		}
		finalStatus := "unknown"
		if deps.ServerState != nil {
			if status := deps.ServerState.CurrentStatusSnapshot(server.Name); status != nil {
				finalStatus = status.Status
			}
		}
		outcome := outcomeForStatus(finalStatus)
		message := fmt.Sprintf("Final status: %s", finalStatus)
		if runner.auditOutcomeOverride != "" {
			outcome = runner.auditOutcomeOverride
			if outcome == "interrupted" {
				message = "Maintenance interrupted by application shutdown"
			}
		}
		deps.AuditWithActor(
			actor,
			clientIP,
			auditAction,
			"server",
			server.Name,
			outcome,
			message,
			auditMeta(runner, finalStatus),
		)
	}()

	if !runner.withStatus(func(status *servers.ServerStatus) {
		initStatus(status, policy)
	}) {
		runner.lastErrClass = "permanent"
		if jm := deps.CurrentJobManager(); jm != nil && strings.TrimSpace(runner.jobID) != "" {
			status := jobs.StatusFailed
			phase := jobs.PhaseComplete
			summary := "Server runtime status missing"
			errorClass := "runtime_state"
			if err := jm.Transition(runner.jobID, jobs.Intent{
				Status:     &status,
				Phase:      &phase,
				Summary:    &summary,
				ErrorClass: &errorClass,
			}); err != nil {
				deps.Logf("failed to mark job %q failed after runtime status loss: %v", runner.jobID, err)
			}
		}
		auditHandled = true
		deps.AuditWithActor(
			actor,
			clientIP,
			auditAction,
			"server",
			server.Name,
			"failure",
			"Server runtime status missing",
			map[string]any{
				"job_id":   runner.jobID,
				"job_kind": runner.jobKind,
			},
		)
		return
	}

	runner.setJobPhase(jobs.PhaseDial)
	if !runner.setupSSH(dialOpName) {
		return
	}
	defer runner.closeSession()

	runSteps(runner)
}

func updateRunnerAuditMeta(r *withActorRunner, finalStatus string) map[string]any {
	approvalScope := "none"
	if !r.approvedAt.IsZero() {
		approvalScope = NormalizeApprovalScope(r.approvalScope)
	}
	meta := map[string]any{
		"status":                        finalStatus,
		"job_id":                        r.jobID,
		"ssh_dial_attempts_used":        r.sshDialAttempts,
		"apt_update_attempts_used":      r.aptUpdateAttempts,
		"list_upgradable_attempts_used": r.listUpgradableAttempts,
		"apt_upgrade_attempts_used":     r.aptUpgradeAttempts,
		"total_attempts_used":           r.sshDialAttempts + r.aptUpdateAttempts + r.listUpgradableAttempts + r.aptUpgradeAttempts,
		"last_error_class":              r.lastErrClass,
		"retry_exhausted":               r.retryExhausted,
		"prechecks_passed":              r.prechecksPassed,
		"precheck_failed":               r.precheckFailed,
		"precheck_results":              r.precheckResults,
		"application_postcheck_profile": r.applicationProfile,
		"application_postcheck_results": r.applicationResults,
		"postchecks_enabled":            r.postchecksEnabled,
		"postchecks_passed":             r.postchecksPassed,
		"postcheck_failed":              r.postcheckFailed,
		"postcheck_warnings":            r.postcheckWarnings,
		"postcheck_results":             r.postcheckResults,
		"upgrade_completed":             r.upgradeCompleted,
		"pre_update_failed_units":       r.preUpdateFailedUnits,
		"approval_scope":                approvalScope,
		"approved_package_count":        len(r.approvedPackages),
		"approved_packages":             append([]string(nil), r.approvedPackages...),
		"upgrade_plan":                  servers.CloneUpgradePlan(r.upgradePlan),
		"package_deferrals":             r.upgradePlan.PackageDeferrals,
		"deferral_revision":             r.upgradePlan.PackageDeferrals.Revision,
		"deferral_rule_count":           len(r.upgradePlan.PackageDeferrals.Rules),
		"deferred_package_count":        len(r.upgradePlan.DeferredPackages),
		"deferred_packages":             r.upgradePlan.DeferredPackages,
		"deferred_security_packages":    r.upgradePlan.DeferredSecurityPackages,
		"deferral_scopes":               r.upgradePlan.DeferralScopes,
		"deferral_decision":             r.deferralDecision(),
		"deferral_block_reason":         r.deferralBlockReason,
		"deferral_observed_revision":    r.deferralObservedRevision,
		"interrupted":                   r.auditOutcomeOverride == "interrupted",
	}
	if !r.startedAt.IsZero() {
		meta["total_elapsed_ms"] = r.deps().Now().Sub(r.startedAt).Milliseconds()
	}
	if !r.approvedAt.IsZero() {
		meta["execution_duration_ms"] = r.deps().Now().Sub(r.approvedAt).Milliseconds()
	}
	return meta
}

func commandRunnerAuditMeta(r *withActorRunner, finalStatus string) map[string]any {
	meta := map[string]any{
		"job_id":                 r.jobID,
		"job_kind":               r.jobKind,
		"status":                 finalStatus,
		"ssh_dial_attempts_used": r.sshDialAttempts,
		"command_attempts_used":  r.commandAttempts,
		"total_attempts_used":    r.sshDialAttempts + r.commandAttempts,
		"last_error_class":       r.lastErrClass,
		"retry_exhausted":        r.retryExhausted,
	}
	meta["deferral_revision"] = r.upgradePlan.PackageDeferrals.Revision
	meta["package_deferrals"] = r.upgradePlan.PackageDeferrals
	meta["deferral_decision"] = r.deferralDecision()
	meta["deferral_block_reason"] = r.deferralBlockReason
	r.addScheduledCommandAuditMeta(meta)
	return meta
}

func (r *withActorRunner) refreshFactsAfterSuccessfulUpdate() bool {
	if r == nil || r.session == nil {
		return true
	}
	deps := r.deps()
	ctx := r.maintenanceContext()
	record := r.session.CollectServerFacts(ctx)
	if err := ctx.Err(); err != nil {
		r.interruptForShutdown("Update interrupted during final host facts refresh.")
		return false
	}
	if err := deps.SaveServerFacts(record); err != nil {
		deps.Logf("failed to refresh facts after update for %q: %v", r.server.Name, err)
	}
	if err := ctx.Err(); err != nil {
		r.interruptForShutdown("Update interrupted before successful completion could be persisted.")
		return false
	}
	return true
}

func (s *Service) RunUpdateJob(req UpdateRunRequest) {
	deps := s.EnsureDeps()
	postcheckCfg := deps.LoadPostUpdateCheckConfig()
	behavior := deps.LoadScheduledJobBehavior(req.JobID)
	if req.ForceManual {
		behavior.AutoApproveScope = ""
	}
	s.runWithActorShared(
		req.Server,
		req.Actor,
		req.ClientIP,
		req.JobID,
		jobs.KindUpdate,
		req.Policy,
		UpdateCompleteAction,
		func(status *servers.ServerStatus, policy RetryPolicy) {
			status.Status = "updating"
			status.RemediationPlanID = ""
			status.RemediationDigest = ""
			status.ApprovalScope = ""
			status.ApprovalConfirmRemovals = false
			status.Upgradable = nil
			status.PendingUpdates = nil
			status.UpgradePlan = servers.UpgradePlan{}
			status.Logs = fmt.Sprintf(
				"Starting Linux Updater...\n%s\nRetries enabled: max_attempts=%d base_delay=%s max_delay=%s jitter=%d%%",
				AptInteractionStrategySummary,
				policy.MaxAttempts,
				policy.BaseDelay,
				policy.MaxDelay,
				policy.JitterPct,
			)
		},
		func(r *withActorRunner, final string) map[string]any {
			meta := updateRunnerAuditMeta(r, final)
			if req.Finished != nil {
				req.Finished(meta)
			}
			return meta
		},
		UpdateCompletionOutcome,
		"update.ssh_dial", "",
		func(r *withActorRunner) {
			r.publishRemediationPlan = req.PublishPlan
			maintenanceCtx := r.maintenanceContext()
			r.setJobPhase(jobs.PhasePrechecks)
			if err := r.captureApplicationProfile(); err != nil {
				r.lastErrClass = "postcheck_configuration"
				r.setErrorLogs("Application post-check configuration unavailable: " + err.Error())
				return
			}
			isBlocking := func(name string, cfg PostUpdateCheckConfig) bool {
				if r.applicationProfile != nil {
					for _, check := range r.applicationProfile.Checks {
						if name == "application/"+check.ID {
							return check.Mode == "blocking"
						}
					}
				}
				return deps.IsPostcheckFailureBlocking(name, cfg)
			}
			r.postchecksEnabled = postcheckCfg.Enabled || r.applicationProfile != nil
			r.appendStatusLog("\nRunning pre-checks...")

			precheckSummary := r.session.RunUpdatePrechecks(maintenanceCtx)
			r.precheckResults = precheckSummary.Results
			for _, result := range precheckSummary.Results {
				state := "PASS"
				if !result.Passed {
					state = "FAIL"
				}
				line := fmt.Sprintf("\nPre-check %s [%s]: %s", result.Name, state, result.Details)
				if trimmed := strings.TrimSpace(result.Output); trimmed != "" {
					line += fmt.Sprintf(" Output: %s", trimmed)
				}
				r.appendStatusLog(line)
			}
			if precheckSummary.FailedCheck == "application_shutdown" || errors.Is(maintenanceCtx.Err(), context.Canceled) {
				r.precheckFailed = "application_shutdown"
				r.interruptForShutdown("Update interrupted during pre-checks.")
				return
			}
			if !precheckSummary.AllPassed {
				r.precheckFailed = precheckSummary.FailedCheck
				logs := r.currentLogs() + fmt.Sprintf("\nPre-check failed (%s). Update aborted before apt update.", precheckSummary.FailedCheck)
				if !strings.EqualFold(strings.TrimSpace(r.server.User), "root") && failedCheckResultsHaveSudoPolicyError(precheckSummary.Results, nil) {
					r.setSudoPolicyErrorLogs(logs)
					return
				}
				r.lastErrClass = "permanent"
				_ = r.withStatus(func(status *servers.ServerStatus) {
					status.Status = "error"
					status.Logs = logs
				})
				return
			}
			r.prechecksPassed = true
			_ = r.withStatus(func(status *servers.ServerStatus) {
				status.Logs += "\nPre-checks passed.\nRunning apt update..."
			})

			preUpdateFailedUnitsMap := make(map[string]struct{})
			preUpdateFailedUnits, _, preUnitsErr := r.session.ListFailedSystemdUnits(maintenanceCtx)
			if r.handleShutdownCancellation(preUnitsErr, "Update interrupted while capturing the pre-update systemd baseline.") {
				return
			}
			if preUnitsErr != nil {
				r.appendStatusLog(fmt.Sprintf("\nBaseline failed-units snapshot unavailable: %v", preUnitsErr))
			} else {
				r.preUpdateFailedUnits = preUpdateFailedUnits
				for _, unit := range preUpdateFailedUnits {
					preUpdateFailedUnitsMap[unit] = struct{}{}
				}
				if len(preUpdateFailedUnits) > 0 {
					r.appendStatusLog(fmt.Sprintf(
						"\nDetected %d pre-existing failed systemd unit(s) before upgrade: %s.",
						len(preUpdateFailedUnits),
						deps.SummarizeUnitNames(preUpdateFailedUnits, 6),
					))
				}
			}
			if r.handleShutdownCancellation(maintenanceCtx.Err(), "Update interrupted before apt update.") {
				return
			}

			r.setJobPhase(jobs.PhaseAptUpdate)
			r.retryLogFormats["update.apt_update"] = "\napt update attempt %d/%d failed: %v; retrying in %s"
			metadataOutput := newLiveCommandLogSink(r)
			commandResult, err := r.session.RunCommand(maintenanceCtx, HostCommandRequest{
				Operation:         "update.apt_update",
				Command:           AptUpdateCmd,
				Effect:            HostCommandEffectMetadataMutation,
				ReplayPolicy:      ReplayRetryableOutputErrors,
				OnOutput:          metadataOutput.Handle,
				OnAttemptComplete: metadataOutput.Flush,
			})
			metadataOutput.Flush()
			r.aptUpdateAttempts += commandResult.Attempts
			_ = r.withStatus(func(status *servers.ServerStatus) {
				status.APTMetadata = refreshObservation(status.APTMetadata, deps.Now(), commandResult.Stdout+"\n"+commandResult.Stderr, err)
			})
			stdout, stderr := commandResult.Stdout, commandResult.Stderr
			logs := r.currentLogs()
			if !metadataOutput.Received() {
				logs += "\n" + stdout + stderr
			}
			if err != nil {
				if r.handleShutdownCancellation(err, "Update interrupted during apt update.") {
					return
				}
				r.markErrorClass(err)
				logs += fmt.Sprintf("\nError: %v", err)
				r.setCommandErrorLogs(logs, err)
				return
			}

			r.retryLogFormats["update.list_upgradable"] = "\nlist upgradable attempt %d/%d failed: %v; retrying in %s"
			discoveryResult, err := r.session.DiscoverPackages(maintenanceCtx, HostOperationRequest{Operation: "update.list_upgradable"})
			r.listUpgradableAttempts += discoveryResult.Attempts
			discovery := discoveryResult.Outcome
			if err == nil {
				discovery, err = r.applyDeferrals(discovery)
			}
			if err != nil {
				if r.handleShutdownCancellation(err, "Update interrupted while discovering upgradable packages.") {
					return
				}
				r.markErrorClass(err)
				r.setErrorLogs(logs + fmt.Sprintf("\nError listing upgradable: %v", err))
				return
			}
			if r.handleShutdownCancellation(maintenanceCtx.Err(), "Update interrupted after package discovery.") {
				return
			}

			r.upgradePlan = discovery.UpgradePlan
			_ = r.withStatus(func(status *servers.ServerStatus) {
				status.EmptyPackageDiscoveryRefreshAt = ""
				if discovery.Empty() && discovery.AvailableUpdatesComplete {
					status.EmptyPackageDiscoveryRefreshAt = status.APTMetadata.LastRefreshAt
				}
			})
			if discovery.Empty() {
				if !r.refreshFactsAfterSuccessfulUpdate() {
					return
				}
				_ = r.withStatus(func(status *servers.ServerStatus) {
					status.Status = "done"
					status.ApprovalScope = ""
					status.ApprovalConfirmRemovals = false
					status.PendingUpdates = nil
					status.UpgradePlan = servers.UpgradePlan{}
					status.Logs = logs + "\nNo packages to upgrade."
				})
				return
			}

			planDiskResult := r.session.RunPlanDiskPrecheck(maintenanceCtx, discovery.UpgradePlan)
			if r.handleShutdownCancellation(maintenanceCtx.Err(), "Update interrupted during the plan-aware disk pre-check.") {
				return
			}
			r.precheckResults = append(r.precheckResults, planDiskResult)
			planDiskState := "PASS"
			if !planDiskResult.Passed {
				planDiskState = "FAIL"
			}
			planDiskLog := fmt.Sprintf("\nPre-check %s [%s]: %s", planDiskResult.Name, planDiskState, planDiskResult.Details)
			if trimmed := strings.TrimSpace(planDiskResult.Output); trimmed != "" {
				planDiskLog += fmt.Sprintf(" Output: %s", trimmed)
			}
			r.appendStatusLog(planDiskLog)
			if !planDiskResult.Passed {
				r.lastErrClass = "permanent"
				r.prechecksPassed = false
				r.precheckFailed = planDiskResult.Name
				_ = r.withStatus(func(status *servers.ServerStatus) {
					status.Status = runtimepkg.StatusError
					status.ApprovalScope = ""
					status.ApprovalConfirmRemovals = false
					status.Upgradable = nil
					status.PendingUpdates = nil
					status.UpgradePlan = servers.CloneUpgradePlan(discovery.UpgradePlan)
					status.ApplicationPostcheckProfile = postchecks.CloneSnapshot(r.applicationProfile)
					status.Logs += "\nPlan-aware disk pre-check failed. Update aborted before approval or package mutation."
				})
				return
			}
			approvalChanged := false
			for {
				if req.ForceManual {
					inventory, distro, err := r.readRemediationInventory()
					if err != nil {
						r.setErrorLogs(r.currentLogs() + "\nCannot bind remediation inventory: " + err.Error())
						return
					}
					r.remediationInventory = inventory
					r.remediationDistro = distro
					scopes, err := r.readRemediationScopes(discovery)
					if err != nil {
						r.setErrorLogs(r.currentLogs() + "\nCannot simulate remediation scopes: " + err.Error())
						return
					}
					sources, err := r.readRemediationSources(discovery, scopes, inventory, distro)
					if err != nil {
						r.setErrorLogs(r.currentLogs() + "\nCannot bind remediation source/candidate identity: " + err.Error())
						return
					}
					facts := r.session.CollectServerFacts(maintenanceCtx)
					r.remediationPreparation = RemediationPreparation{Sources: sources, Scopes: scopes, Inventory: inventory, Prechecks: append([]PrecheckResult{}, r.precheckResults...), FailedUnits: append([]string{}, r.preUpdateFailedUnits...), RebootRequired: facts.RebootRequired, RunningKernel: facts.RunningKernelVersion, LatestInstalledKernel: facts.LatestInstalledKernelVersion, ObservedAt: deps.Now().UTC().Format(time.RFC3339Nano)}
				}
				logs = r.currentLogs()
				deps.UpdateScheduledDiscoveryMeta(r.jobID, discovery)
				autoScope := behavior.AutoApproveScope
				if approvalChanged {
					autoScope = ""
				}
				autoApproval := EvaluateAutoApproval(autoScope, discovery.PendingUpdates, discovery.UpgradePlan)
				r.automaticApproval = autoApproval.Allowed
				if !r.withStatus(func(status *servers.ServerStatus) {
					status.ApprovalGeneration++
					status.Status = "pending_approval"
					status.ApprovalScope = ""
					status.ApprovalConfirmRemovals = false
					status.Upgradable = append([]string(nil), discovery.Upgradable...)
					status.PendingUpdates = servers.ClonePendingUpdates(discovery.PendingUpdates)
					status.UpgradePlan = servers.CloneUpgradePlan(discovery.UpgradePlan)
					status.ApplicationPostcheckProfile = postchecks.CloneSnapshot(r.applicationProfile)
					status.Logs = logs + "\nUpgradable packages:\n" + strings.Join(discovery.Upgradable, "\n")
				}) {
					return
				}

				if !autoApproval.Allowed && autoApproval.RunnerCommandLog != "" {
					r.appendStatusLog(autoApproval.RunnerCommandLog)
				}
				autoApproveScope := ""
				if autoApproval.Allowed {
					autoApproveScope = autoApproval.Scope
				}
				if autoApproveScope == "" && !req.ForceManual {
					s.StartPendingCVEEnrichment(r.server, discovery.PendingUpdates, r.jobID, r.actor, r.clientIP)
				}

				if autoApproveScope != "" {
					autoApproved := false
					if deps.ServerState != nil {
						deps.ServerState.Lock()
						status := deps.ServerState.StatusMap()[r.server.Name]
						if status != nil && status.Status == "pending_approval" {
							r.approvalScope = autoApproveScope
							r.approvalConfirmRemovals = false
							status.ApprovalScope = r.approvalScope
							status.ApprovalConfirmRemovals = false
							status.Status = "approved"
							r.approvedPackages = append([]string(nil), autoApproval.SelectedPackages...)
							autoApproved = true
						}
						deps.ServerState.Unlock()
					}
					if !autoApproved {
						return
					}
					r.approvedAt = deps.Now()
				} else {
					r.closeSession()
					approvalDeadline := deps.Now().Add(behavior.ApprovalTimeout)
					for {
						if err := deps.WaitForApprovalPollContext(maintenanceCtx); err != nil {
							if r.handleShutdownCancellation(err, "Update interrupted while waiting for approval.") {
								return
							}
						}
						currentRules, rulesErr := deps.LoadPackageDeferrals(r.server, r.jobID)
						rulesChanged := currentRules.Revision != discovery.UpgradePlan.PackageDeferrals.Revision

						approved := false
						cancelledByUser := false
						approvalTimedOut := false
						approvalUnavailable := false
						if deps.ServerState != nil {
							deps.ServerState.Lock()
							status := deps.ServerState.StatusMap()[r.server.Name]
							if status != nil {
								if status.Status == "approved" {
									r.approvalScope = NormalizeApprovalScope(status.ApprovalScope)
									r.approvalConfirmRemovals = status.ApprovalConfirmRemovals
									r.approvedPackages = PackagesForApprovalScope(r.approvalScope, status.PendingUpdates)
									approved = true
								} else if status.Status == "cancelled" {
									cancelledByUser = true
									status.Status = "idle"
									status.ApprovalScope = ""
									status.ApprovalConfirmRemovals = false
									status.Logs = ""
									status.Upgradable = nil
									status.PendingUpdates = nil
									status.UpgradePlan = servers.UpgradePlan{}
								} else if status.Status != "pending_approval" {
									approvalUnavailable = true
								} else if deps.Now().After(approvalDeadline) {
									approvalTimedOut = true
									status.Status = "idle"
									status.ApprovalScope = ""
									status.ApprovalConfirmRemovals = false
									status.Logs = ""
									status.Upgradable = nil
									status.PendingUpdates = nil
									status.UpgradePlan = servers.UpgradePlan{}
								}
							}
							deps.ServerState.Unlock()
						}
						if approved && rulesErr == nil && !rulesChanged {
							r.approvedAt = deps.Now()
							break
						}
						if cancelledByUser || approvalUnavailable {
							return
						}
						if approvalTimedOut {
							jm := deps.CurrentJobManager()
							if jm != nil && strings.TrimSpace(r.jobID) != "" {
								jobStatus := jobs.StatusCancelled
								phase := jobs.PhaseComplete
								summary := "Approval window expired"
								if err := jm.Transition(r.jobID, jobs.Intent{
									Status: &jobStatus, Phase: &phase, Summary: &summary,
								}); err == nil && deps.AuditWithActor != nil {
									deps.AuditWithActor(r.actor, "", "approval.expired", "server", r.server.Name, "success", "Update approval expired", map[string]any{"job_id": r.jobID, "approval_generation": r.approvalGeneration})
								}
							}
							return
						}
						if rulesErr != nil {
							r.setErrorLogs(r.currentLogs() + "\nPackage deferral revalidation failed: " + rulesErr.Error())
							return
						}
						if rulesChanged {
							r.approvalScope = ApprovalScopeAll
							break
						}
					}
				}

				previousRemediationDiscovery := discovery
				fresh, changed, err := r.revalidateApproval(discovery)
				if req.ForceManual {
					inventory, distro, inventoryErr := r.readRemediationInventory()
					if inventoryErr != nil {
						r.setErrorLogs(r.currentLogs() + "\nCannot revalidate remediation inventory: " + inventoryErr.Error())
						return
					}
					if !reflect.DeepEqual(inventory, r.remediationInventory) || distro != r.remediationDistro {
						changed = true
					}
					scopes, scopeErr := r.readRemediationScopes(fresh)
					if scopeErr != nil {
						r.setErrorLogs(r.currentLogs() + "\nCannot revalidate remediation scopes: " + scopeErr.Error())
						return
					}
					sources, sourceErr := r.readRemediationSources(fresh, scopes, inventory, distro)
					if sourceErr != nil {
						r.setErrorLogs(r.currentLogs() + "\nCannot revalidate remediation source/candidate identity: " + sourceErr.Error())
						return
					}
					if sources.Digest != r.remediationPreparation.Sources.Digest {
						changed = true
					}
					if !reflect.DeepEqual(scopes, r.remediationPreparation.Scopes) {
						changed = true
					}
				}
				if req.ForceManual && !remediationDiscoveryEqual(previousRemediationDiscovery, fresh) {
					changed = true
				}
				if err != nil {
					if r.handleShutdownCancellation(err, "Update interrupted while revalidating approval.") {
						return
					}
					r.lastErrClass = "approval_revalidation"
					r.setErrorLogs(r.currentLogs() + fmt.Sprintf("\nApproval revalidation failed: %v", err))
					return
				}
				discovery = fresh
				r.upgradePlan = fresh.UpgradePlan
				deps.UpdateScheduledDiscoveryMeta(r.jobID, discovery)
				if discovery.Empty() {
					if !r.refreshFactsAfterSuccessfulUpdate() {
						return
					}
					_ = r.withStatus(func(status *servers.ServerStatus) {
						status.Status = "done"
						status.ApprovalScope = ""
						status.ApprovalConfirmRemovals = false
						status.Upgradable = nil
						status.PendingUpdates = nil
						status.UpgradePlan = servers.UpgradePlan{}
						status.Logs += "\nNo packages remain after approval revalidation."
					})
					return
				}
				if discovery.UpgradePlan.PackageDeferrals.Revision == "" && (r.approvalScope == ApprovalScopeSecurity || r.approvalScope == ApprovalScopeSecurityKeptBack) && len(PackagesForApprovalScope(r.approvalScope, discovery.PendingUpdates)) == 0 {
					changed = false
				}

				profileChanged, profileErr := r.applicationProfileChanged()
				if profileErr != nil {
					r.lastErrClass = "postcheck_configuration"
					r.setErrorLogs(r.currentLogs() + "\nApplication post-check revalidation failed: " + profileErr.Error())
					return
				}
				if profileChanged {
					r.postchecksEnabled = postcheckCfg.Enabled || r.applicationProfile != nil
					changed = true
					r.appendStatusLog("\nApplication post-check profile changed. Review the refreshed expectations and approve again.")
				}
				if !changed {
					break
				}
				approvalChanged = true
				r.approvedAt = time.Time{}
				r.approvalConfirmRemovals = false
				r.appendStatusLog("\nPackage or removal plan changed since approval. Review the refreshed plan and approve again.")
			}

			approvalRun := InterpretApprovedScope(r.approvalScope, discovery.PendingUpdates, r.upgradePlan, ApprovalScopeOptions{ConfirmRemovals: r.approvalConfirmRemovals})
			r.approvalScope = approvalRun.Scope
			r.approvedPackages = append([]string(nil), approvalRun.SelectedPackages...)

			if approvalRun.SkipUpgrade {
				if r.session == nil && !r.setupSSH("update.ssh_dial") {
					return
				}
				if !r.refreshFactsAfterSuccessfulUpdate() {
					return
				}
				_ = r.withStatus(func(status *servers.ServerStatus) {
					status.Status = "done"
					status.ApprovalScope = ""
					status.ApprovalConfirmRemovals = false
					status.Upgradable = nil
					status.PendingUpdates = nil
					status.UpgradePlan = servers.UpgradePlan{}
					status.Logs += approvalRun.RunnerApprovalLog
				})
				return
			}

			if req.ValidatePlan != nil {
				if err := req.ValidatePlan(); err != nil {
					r.lastErrClass = "remediation_plan_drift"
					r.setErrorLogs(r.currentLogs() + "\nRemediation plan changed: " + err.Error() + ". Prepare and approve again.")
					return
				}
			}
			if !r.requireMutationPhase(jobs.PhaseAptUpgrade) {
				return
			}
			_ = r.withStatus(func(status *servers.ServerStatus) {
				status.Status = "upgrading"
				status.ApprovalScope = ""
				status.ApprovalConfirmRemovals = false
				status.Upgradable = nil
				status.PendingUpdates = nil
				status.UpgradePlan = servers.UpgradePlan{}
				status.Logs += approvalRun.RunnerApprovalLog
			})

			if !approvalRun.Allowed {
				r.lastErrClass = "permanent"
				r.setErrorLogs(r.currentLogs() + approvalRun.RunnerErrorLog)
				return
			}
			if r.session == nil && !r.setupSSH("update.ssh_dial") {
				return
			}
			releaseDeferrals, guardErr := r.guardPackageDeferrals()
			if guardErr != nil {
				r.lastErrClass = "package_deferral_drift"
				r.deferralBlockReason = guardErr.Error()
				r.setErrorLogs(r.currentLogs() + "\n" + guardErr.Error())
				return
			}
			defer releaseDeferrals()
			upgradeCmd := approvalRun.Command
			r.appendStatusLog(approvalRun.RunnerCommandLog)
			r.retryLogFormats["update.apt_upgrade"] = "\napt upgrade attempt %d/%d failed: %v; retrying in %s"
			liveOutput := newLiveCommandLogSink(r)
			commandResult, err = r.session.RunCommand(maintenanceCtx, HostCommandRequest{
				Operation:         "update.apt_upgrade",
				Command:           upgradeCmd,
				Effect:            HostCommandEffectPackageStateMutation,
				ReplayPolicy:      ReplayRetryableOutputErrors,
				OnOutput:          liveOutput.Handle,
				OnAttemptComplete: liveOutput.Flush,
			})
			liveOutput.Flush()
			releaseDeferrals()
			if err != nil && len(r.upgradePlan.PackageDeferrals.Rules) > 0 {
				r.deferralBlockReason = strings.TrimSpace(commandResult.Stdout + " " + commandResult.Stderr + " " + err.Error())
				if len(r.deferralBlockReason) > 120 {
					r.deferralBlockReason = r.deferralBlockReason[:120]
				}
			}
			r.aptUpgradeAttempts += commandResult.Attempts
			stdout, stderr = commandResult.Stdout, commandResult.Stderr
			logs = r.currentLogs()
			if !liveOutput.Received() {
				logs += "\n" + stdout + stderr
			}
			if err != nil {
				if r.handleShutdownCancellation(err, "Update interrupted during package mutation.") {
					return
				}
				r.markErrorClass(err)
				logs += fmt.Sprintf("\nError: %v", err)
				r.setCommandErrorLogs(logs, err)
				return
			}
			r.upgradeCompleted = true

			if !postcheckCfg.Enabled && r.applicationProfile == nil {
				r.postchecksPassed = true
				if !r.refreshFactsAfterSuccessfulUpdate() {
					return
				}
				_ = r.withStatus(func(status *servers.ServerStatus) {
					status.Status = "done"
					status.ApprovalScope = ""
					status.ApprovalConfirmRemovals = false
					status.PendingUpdates = nil
					status.UpgradePlan = servers.UpgradePlan{}
					status.Logs = logs + "\nUpgrade completed."
				})
				return
			}

			r.setJobPhase(jobs.PhasePostchecks)
			_ = r.withStatus(func(status *servers.ServerStatus) {
				status.Status = "upgrading"
				status.Logs = logs + "\nUpgrade completed.\nRunning post-update health checks..."
			})

			inspectionSummary := r.session.RunPostUpdateHealthChecks(maintenanceCtx, postcheckCfg, preUpdateFailedUnitsMap)
			if r.handleShutdownCancellation(maintenanceCtx.Err(), "Update interrupted during post-update health checks.") {
				return
			}
			r.applicationResults = runApplicationChecks(maintenanceCtx, r.session, r.applicationProfile, deps.Now, deps.SleepContext)
			persistErr := r.persistApplicationChecks()
			if r.handleShutdownCancellation(maintenanceCtx.Err(), "Update interrupted during application post-checks.") {
				return
			}
			if persistErr != nil {
				r.lastErrClass = "persistence"
				r.setErrorLogs(r.currentLogs() + "\nCould not persist application post-check results.")
				return
			}
			for _, result := range r.applicationResults {
				inspectionSummary.Results = append(inspectionSummary.Results, PrecheckResult{Name: "application/" + result.ID, Passed: result.Passed, Details: result.Details})
			}
			postcheckSummary := applyPostcheckPolicy(inspectionSummary.Results, postcheckCfg, isBlocking)
			r.postcheckResults = postcheckSummary.Results
			r.postcheckWarnings = postcheckSummary.Warnings
			for _, result := range postcheckSummary.Results {
				state := "PASS"
				if !result.Passed {
					if isBlocking(result.Name, postcheckCfg) {
						state = "FAIL"
					} else {
						state = "WARN"
					}
				}
				line := fmt.Sprintf("\nPost-check %s [%s]: %s", result.Name, state, result.Details)
				if trimmed := strings.TrimSpace(result.Output); trimmed != "" {
					line += fmt.Sprintf("\nOutput:\n%s", trimmed)
				}
				r.appendStatusLog(line)
			}
			if !postcheckSummary.AllPassed {
				r.postcheckFailed = postcheckSummary.FailedCheck
				r.postchecksPassed = false
				logs := r.currentLogs() + fmt.Sprintf("\nUpgrade completed but post-check failed (%s).", postcheckSummary.FailedCheck)
				if !strings.EqualFold(strings.TrimSpace(r.server.User), "root") && failedCheckResultsHaveSudoPolicyError(postcheckSummary.Results, func(name string) bool {
					return isBlocking(name, postcheckCfg)
				}) {
					r.lastErrClass = "sudo_policy"
					_ = r.withStatus(func(status *servers.ServerStatus) {
						status.Status = runtimepkg.StatusError
						status.ApprovalScope = ""
						status.ApprovalConfirmRemovals = false
						status.PendingUpdates = nil
						status.UpgradePlan = servers.UpgradePlan{}
						status.Logs = logs + "\nPasswordless APT access is missing or outdated. Click Enable apt for this server, enter the host's sudo password, wait for it to succeed, then retry the update."
					})
					return
				}
				r.lastErrClass = "permanent"
				_ = r.withStatus(func(status *servers.ServerStatus) {
					status.Status = "error"
					status.ApprovalScope = ""
					status.ApprovalConfirmRemovals = false
					status.PendingUpdates = nil
					status.UpgradePlan = servers.UpgradePlan{}
					status.Logs = logs
				})
				return
			}

			r.postchecksPassed = true
			finalLogs := r.currentLogs()
			if postcheckSummary.Warnings > 0 {
				if !r.refreshFactsAfterSuccessfulUpdate() {
					return
				}
				_ = r.withStatus(func(status *servers.ServerStatus) {
					status.Status = "done"
					status.ApprovalScope = ""
					status.ApprovalConfirmRemovals = false
					status.PendingUpdates = nil
					status.UpgradePlan = servers.UpgradePlan{}
					status.Logs = finalLogs + fmt.Sprintf("\nUpgrade completed with %d post-check warning(s).", postcheckSummary.Warnings)
				})
				return
			}

			if !r.refreshFactsAfterSuccessfulUpdate() {
				return
			}
			_ = r.withStatus(func(status *servers.ServerStatus) {
				status.Status = "done"
				status.ApprovalScope = ""
				status.ApprovalConfirmRemovals = false
				status.PendingUpdates = nil
				status.UpgradePlan = servers.UpgradePlan{}
				status.Logs = finalLogs + "\nUpgrade completed.\nPost-update health checks passed."
			})
		},
	)
}

func applyPostcheckPolicy(results []PrecheckResult, cfg PostUpdateCheckConfig, isBlocking func(string, PostUpdateCheckConfig) bool) PostcheckSummary {
	summary := PostcheckSummary{AllPassed: true, Results: results}
	for _, result := range results {
		if result.Passed {
			continue
		}
		if isBlocking(result.Name, cfg) {
			summary.AllPassed = false
			if summary.FailedCheck == "" {
				summary.FailedCheck = result.Name
			}
			continue
		}
		summary.Warnings++
	}
	return summary
}

func (s *Service) RunSudoersBootstrapJob(req SudoersRunRequest) {
	s.runCommandJob(req.Server, req.Actor, req.ClientIP, req.JobID, jobs.KindSudoersEnable, req.Policy, "sudoers.enable.complete", "sudoers.enable.ssh_dial", "", "Configuring passwordless apt sudoers...", func(r *withActorRunner) {
		r.setJobPhase(jobs.PhaseApply)
		cmd, err := BuildSudoersBootstrapCommand(r.server.User)
		if err != nil {
			r.lastErrClass = "validation"
			r.setErrorLogs(r.currentLogs() + "\nError: " + err.Error())
			return
		}
		r.runSingleCommand("sudoers.enable.command", "\nsudoers enable attempt %d/%d failed: %v; retrying in %s", cmd, HostCommandEffectSystemStateMutation, ReplayRetryableErrors, false, func() io.Reader {
			return strings.NewReader(req.SudoPassword + "\n")
		}, "\nRestricted SimpleLinuxUpdater sudoers helper enabled.")
	})
}

func (s *Service) RunSudoersDisableJob(req SudoersRunRequest) {
	s.runCommandJob(req.Server, req.Actor, req.ClientIP, req.JobID, jobs.KindSudoersDisable, req.Policy, "sudoers.disable.complete", "sudoers.disable.ssh_dial", "", "Disabling passwordless apt sudoers...", func(r *withActorRunner) {
		r.setJobPhase(jobs.PhaseApply)
		cmd, err := BuildSudoersDisableCommand(r.server.User)
		if err != nil {
			r.lastErrClass = "validation"
			r.setErrorLogs(r.currentLogs() + "\nError: " + err.Error())
			return
		}
		r.runSingleCommand("sudoers.disable.command", "\nsudoers disable attempt %d/%d failed: %v; retrying in %s", cmd, HostCommandEffectSystemStateMutation, ReplayRetryableErrors, false, func() io.Reader {
			return strings.NewReader(req.SudoPassword + "\n")
		}, "\nRestricted SimpleLinuxUpdater sudoers helper disabled.")
	})
}

func (s *Service) RunAutoremoveJob(req AutoremoveRunRequest) {
	s.runCommandJob(req.Server, req.Actor, req.ClientIP, req.JobID, jobs.KindAutoremove, req.Policy, "autoremove.complete", "autoremove.ssh_dial", "", "Running apt autoremove...\n"+AptInteractionStrategySummary, func(r *withActorRunner) {
		release, allowed := r.guardUnplannedPackageMutation()
		defer release()
		if !allowed {
			return
		}
		if !r.requireMutationPhase(jobs.PhaseAutoremove) {
			return
		}
		r.runSingleCommand("autoremove.command", "\nautoremove attempt %d/%d failed: %v; retrying in %s", AptAutoremoveCmd, HostCommandEffectPackageStateMutation, ReplayRetryableOutputErrors, true, nil, "\nAutoremove completed.")
	})
}

func (s *Service) RunAptRepairJob(req AptRepairRunRequest) {
	s.runCommandJob(req.Server, req.Actor, req.ClientIP, req.JobID, jobs.KindAptRepair, req.Policy, "apt_repair.complete", "apt_repair.ssh_dial", req.ExpectedHostKey, "Inspecting and repairing APT/DPKG state...\n"+AptInteractionStrategySummary, func(r *withActorRunner) {
		release, allowed := r.guardUnplannedPackageMutation()
		defer release()
		if !allowed {
			return
		}
		if !r.requireMutationPhase(jobs.PhaseReconcile) {
			return
		}
		r.runSingleCommand("apt_repair.command", "\nAPT repair attempt %d/%d failed: %v; retrying in %s", AptRepairCmd, HostCommandEffectPackageStateMutation, ReplayRetryableErrors, true, nil, "\nAPT/DPKG repair completed and package health checks passed.")
	})
}

func (s *Service) RunRebootJob(req RebootRunRequest) {
	s.runWithActorShared(
		req.Server, req.Actor, req.ClientIP, req.JobID, jobs.KindReboot, req.Policy,
		"reboot.complete",
		func(status *servers.ServerStatus, policy RetryPolicy) {
			status.Status = runtimepkg.StatusRebooting
			status.Logs = fmt.Sprintf("Starting controlled reboot...\nRetries enabled: max_attempts=%d base_delay=%s max_delay=%s jitter=%d%%", policy.MaxAttempts, policy.BaseDelay, policy.MaxDelay, policy.JitterPct)
		},
		commandRunnerAuditMeta,
		DoneOnlyOutcome,
		"reboot.ssh_dial", "",
		func(r *withActorRunner) {
			maintenanceCtx := r.maintenanceContext()
			baseline := r.session.CollectServerFacts(maintenanceCtx)
			if r.handleShutdownCancellation(maintenanceCtx.Err(), "Reboot interrupted while capturing the uptime baseline.") {
				return
			}
			if baseline.UptimeSeconds <= 0 {
				r.lastErrClass = "verification"
				r.setErrorLogs(r.currentLogs() + "\nUnable to establish a positive uptime baseline; reboot was not sent.")
				return
			}
			r.appendStatusLog(fmt.Sprintf("\nBaseline captured: uptime=%ds kernel=%s.", baseline.UptimeSeconds, strings.TrimSpace(baseline.RunningKernelVersion)))
			r.setJobPhase(jobs.PhaseReboot)
			result, err := r.session.RunCommand(maintenanceCtx, HostCommandRequest{Operation: "reboot.command", Command: ControlledRebootCmd, Effect: HostCommandEffectSystemStateMutation, ReplayPolicy: ReplayNever})
			r.commandAttempts += result.Attempts
			if err != nil {
				if r.handleShutdownCancellation(err, "Reboot interrupted while sending the reboot command.") {
					return
				}
				r.markErrorClass(err)
				r.setErrorLogs(r.currentLogs() + fmt.Sprintf("\nReboot command failed before acknowledgement: %v", err))
				return
			}
			r.closeSession()
			r.setJobPhase(jobs.PhaseVerify)
			r.appendStatusLog("\nReboot command acknowledged. Waiting for the host to restart and return over SSH...")
			deps := r.deps()
			verifyPolicy := r.policy
			verifyPolicy.MaxAttempts = 1
			for attempt := 1; attempt <= RebootVerificationAttempts; attempt++ {
				if err := deps.SleepContext(maintenanceCtx, RebootVerificationInterval); err != nil {
					if r.handleShutdownCancellation(err, "Reboot verification interrupted by application shutdown.") {
						return
					}
				}
				session, openErr := deps.HostMaintenanceSessions.Open(maintenanceCtx, HostMaintenanceSessionRequest{
					Server: r.server, RetryPolicy: verifyPolicy, DialOperation: "reboot.verify.ssh_dial", CommandTimeout: r.commandTimeout,
				})
				if openErr != nil {
					if r.handleShutdownCancellation(openErr, "Reboot verification interrupted by application shutdown.") {
						return
					}
					r.appendStatusLog(fmt.Sprintf("\nReboot verification %d/%d: host not reachable yet.", attempt, RebootVerificationAttempts))
					continue
				}
				facts := session.CollectServerFacts(maintenanceCtx)
				_ = session.Close()
				if r.handleShutdownCancellation(maintenanceCtx.Err(), "Reboot verification interrupted while collecting host facts.") {
					return
				}
				if facts.UptimeSeconds > 0 && facts.UptimeSeconds < baseline.UptimeSeconds {
					if facts.RebootRequired == nil {
						r.appendStatusLog(fmt.Sprintf("\nReboot verification %d/%d: reboot-required marker could not be verified.", attempt, RebootVerificationAttempts))
						continue
					}
					if *facts.RebootRequired {
						r.appendStatusLog(fmt.Sprintf("\nReboot verification %d/%d: host returned, but still reports reboot required.", attempt, RebootVerificationAttempts))
						continue
					}
					if err := deps.SaveServerFacts(facts); err != nil {
						deps.Logf("failed to persist post-reboot facts for %q: %v", r.server.Name, err)
					}
					if r.handleShutdownCancellation(maintenanceCtx.Err(), "Reboot verification interrupted while persisting host facts.") {
						return
					}
					logs := r.currentLogs()
					_ = r.withStatus(func(status *servers.ServerStatus) {
						status.Status = runtimepkg.StatusDone
						status.Logs = logs + fmt.Sprintf("\nReboot verified: SSH restored, uptime reset to %ds, running kernel=%s.", facts.UptimeSeconds, strings.TrimSpace(facts.RunningKernelVersion))
					})
					return
				}
				r.appendStatusLog(fmt.Sprintf("\nReboot verification %d/%d: SSH reachable, but uptime reset is not proven yet.", attempt, RebootVerificationAttempts))
			}
			r.lastErrClass = "verification"
			r.setErrorLogs(r.currentLogs() + "\nReboot could not be verified before the verification window expired.")
		},
	)
}

func (s *Service) runCommandJob(server servers.Server, actor, clientIP, jobID, jobKind string, policy RetryPolicy, auditAction, dialOpName, expectedHostKey, description string, runSteps func(*withActorRunner)) {
	s.runWithActorShared(
		server,
		actor,
		clientIP,
		jobID,
		jobKind,
		policy,
		auditAction,
		func(status *servers.ServerStatus, policy RetryPolicy) {
			if jobKind == jobs.KindAutoremove {
				status.Status = "autoremove"
			} else if jobKind == jobs.KindAptRepair {
				status.Status = runtimepkg.StatusRepairing
			} else {
				status.Status = "sudoers"
			}
			if strings.TrimSpace(status.Logs) == "" {
				status.Logs = "Starting Linux Updater..."
			}
			status.Logs += fmt.Sprintf(
				"\nRetries enabled: max_attempts=%d base_delay=%s max_delay=%s jitter=%d%%\n%s",
				policy.MaxAttempts,
				policy.BaseDelay,
				policy.MaxDelay,
				policy.JitterPct,
				description,
			)
		},
		commandRunnerAuditMeta,
		DoneOnlyOutcome,
		dialOpName, expectedHostKey,
		runSteps,
	)
}

func (r *withActorRunner) runSingleCommand(opName, retryLogFormat, cmd string, effect HostCommandEffect, replayPolicy HostCommandReplayPolicy, streamOutput bool, stdin func() io.Reader, successSuffix string) {
	r.retryLogFormats[opName] = retryLogFormat
	var liveOutput *liveCommandLogSink
	if streamOutput {
		liveOutput = newLiveCommandLogSink(r)
	}
	request := HostCommandRequest{
		Operation:    opName,
		Command:      cmd,
		Effect:       effect,
		Stdin:        stdin,
		ReplayPolicy: replayPolicy,
	}
	if liveOutput != nil {
		request.OnOutput = liveOutput.Handle
		request.OnAttemptComplete = liveOutput.Flush
	}
	result, err := r.session.RunCommand(r.maintenanceContext(), request)
	if liveOutput != nil {
		liveOutput.Flush()
	}
	r.commandAttempts += result.Attempts
	stdout, stderr := result.Stdout, result.Stderr
	logs := r.currentLogs()
	if liveOutput == nil || !liveOutput.Received() {
		logs += "\n" + stdout + stderr
	}
	if err != nil {
		if r.handleShutdownCancellation(err, "Maintenance operation interrupted by application shutdown.") {
			return
		}
		r.markErrorClass(err)
		logs += fmt.Sprintf("\nError: %v", err)
		r.setCommandErrorLogs(logs, err)
		return
	}
	_ = r.withStatus(func(status *servers.ServerStatus) {
		status.Status = "done"
		status.Logs = logs + successSuffix
	})
}

func (s *Service) ApprovePendingUpdate(name, scope string) (exists bool, approved bool) {
	return s.ApprovePendingUpdateWithOptions(name, scope, servers.ApprovalOptions{})
}

func (s *Service) ApprovePendingUpdateWithOptions(name, scope string, opts servers.ApprovalOptions) (exists bool, approved bool) {
	deps := s.EnsureDeps()
	if deps.ServerState == nil {
		return false, false
	}
	return deps.ServerState.ApprovePendingUpdateWithOptions(name, scope, opts)
}

func (s *Service) CancelPendingUpdate(name string) (exists bool, cancelled bool) {
	deps := s.EnsureDeps()
	if deps.ServerState == nil {
		return false, false
	}
	return deps.ServerState.CancelPendingUpdate(name)
}

type pendingApprovalIdentity struct {
	jobID      string
	generation uint64
}

func (id pendingApprovalIdentity) matches(status *servers.ServerStatus) bool {
	return status != nil && status.Status == "pending_approval" && status.JobID == id.jobID && status.ApprovalGeneration == id.generation
}

func (s *Service) StartPendingCVEEnrichment(server servers.Server, updates []servers.PendingUpdate, parentJobID, actor, clientIP string) {
	deps := s.EnsureDeps()
	if deps.ServerState == nil {
		return
	}
	snapshot := deps.ServerState.CurrentStatusSnapshot(server.Name)
	if snapshot == nil || snapshot.JobID != strings.TrimSpace(parentJobID) {
		return
	}
	identity := pendingApprovalIdentity{jobID: snapshot.JobID, generation: snapshot.ApprovalGeneration}
	updates = servers.ClonePendingUpdates(updates)
	packages := PendingCVEPackages(updates)
	if len(packages) == 0 {
		return
	}

	var jobID string
	if jm := deps.CurrentJobManager(); jm != nil {
		job, err := jm.CreateJob(jobs.CreateParams{
			Kind:        jobs.KindCVEEnrichment,
			ParentJobID: strings.TrimSpace(parentJobID),
			ServerName:  server.Name,
			Actor:       actor,
			ClientIP:    clientIP,
			Status:      jobs.StatusQueued,
			Phase:       jobs.PhaseDial,
		})
		if err != nil {
			deps.Logf("failed to create CVE enrichment job for %q: %v", server.Name, err)
			for _, pkg := range packages {
				if !s.updatePendingPackageCVEState(server.Name, identity, pkg, "unavailable", []string{}) {
					return
				}
			}
			return
		}
		jobID = job.ID
	}

	markSuperseded := func() {
		if jm := deps.CurrentJobManager(); jm != nil && jobID != "" {
			status, phase, summary := jobs.StatusCancelled, jobs.PhaseComplete, "Approval plan changed before CVE enrichment finished"
			_, _ = jm.TransitionActive(jobID, jobs.Intent{Status: &status, Phase: &phase, Summary: &summary})
		}
	}

	markInterrupted := func(err error) {
		if jm := deps.CurrentJobManager(); jm != nil && strings.TrimSpace(jobID) != "" {
			status := jobs.StatusInterrupted
			phase := jobs.PhaseComplete
			summary := "CVE enrichment interrupted by application shutdown"
			errorClass := "interrupted"
			metaMap := map[string]any{}
			if err != nil {
				metaMap["error"] = err.Error()
			}
			meta := jobs.MarshalJSON(metaMap)
			_ = jm.Transition(jobID, jobs.Intent{
				Status:     &status,
				Phase:      &phase,
				Summary:    &summary,
				ErrorClass: &errorClass,
				MetaJSON:   &meta,
			})
		}
	}

	deps.StartJobRunner(jobID, func() {
		defer func() {
			if !s.serverPendingApproval(server.Name, identity) {
				markSuperseded()
			}
		}()
		if !s.serverPendingApproval(server.Name, identity) {
			markSuperseded()
			return
		}
		if jm := deps.CurrentJobManager(); jm != nil && strings.TrimSpace(jobID) != "" {
			phase := jobs.PhaseDial
			summary := "Connecting for CVE enrichment"
			_ = jm.Transition(jobID, jobs.Intent{Phase: &phase, Summary: &summary})
		}
		cveSession, err := deps.HostMaintenanceSessions.Open(context.Background(), HostMaintenanceSessionRequest{
			Server:         server,
			RetryPolicy:    RetryPolicy{MaxAttempts: 2, BaseDelay: 250 * time.Millisecond, MaxDelay: 250 * time.Millisecond},
			DialReplay:     ReplayAllDialErrors,
			DialOperation:  "cve_enrichment.ssh_dial",
			CommandTimeout: CVELookupCommandTimeout,
			OnRetry: func(event HostRetryEvent) {
				deps.Logf("CVE enrichment dial attempt %d failed for server %q: %v", event.Attempt, server.Name, event.Err)
			},
		})
		if err != nil {
			if errors.Is(err, context.Canceled) {
				markInterrupted(err)
				return
			}
			if !s.serverPendingApproval(server.Name, identity) {
				markSuperseded()
				return
			}
			deps.Logf("CVE enrichment dial attempt 2 failed for server %q: %v", server.Name, err)
			if jm := deps.CurrentJobManager(); jm != nil && strings.TrimSpace(jobID) != "" {
				status := jobs.StatusFailed
				phase := jobs.PhaseComplete
				summary := "Failed to connect for CVE enrichment"
				errorClass := "dial"
				meta := jobs.MarshalJSON(map[string]any{"error": err.Error()})
				_ = jm.Transition(jobID, jobs.Intent{
					Status:     &status,
					Phase:      &phase,
					Summary:    &summary,
					ErrorClass: &errorClass,
					MetaJSON:   &meta,
				})
			}
			for _, pkg := range packages {
				if !s.updatePendingPackageCVEState(server.Name, identity, pkg, "unavailable", []string{}) {
					return
				}
			}
			return
		}
		defer func() { _ = cveSession.Close() }()
		cveCtx := maintenanceContextForSession(cveSession)

		if jm := deps.CurrentJobManager(); jm != nil && strings.TrimSpace(jobID) != "" {
			phase := jobs.PhaseLookup
			summary := "Looking up package CVEs"
			_ = jm.Transition(jobID, jobs.Intent{Phase: &phase, Summary: &summary})
		}
		if err := cveCtx.Err(); err != nil {
			markInterrupted(err)
			return
		}
		if !s.serverPendingApproval(server.Name, identity) {
			if jm := deps.CurrentJobManager(); jm != nil && strings.TrimSpace(jobID) != "" {
				status := jobs.StatusCancelled
				phase := jobs.PhaseComplete
				summary := "Parent update no longer pending approval"
				_ = jm.Transition(jobID, jobs.Intent{
					Status:  &status,
					Phase:   &phase,
					Summary: &summary,
				})
			}
			return
		}
		scannedUpdates, scanErr := deps.VulnerabilityScanner.Scan(withAvailabilityPlan(context.WithValue(cveCtx, availabilityAPTKey{}, snapshot.APTMetadata), PackageDiscoveryOutcome{PendingUpdates: updates, UpgradePlan: snapshot.UpgradePlan}), cveSession, updates)
		if scanErr != nil {
			if errors.Is(scanErr, context.Canceled) || errors.Is(cveCtx.Err(), context.Canceled) {
				markInterrupted(scanErr)
				return
			}
			if !s.serverPendingApproval(server.Name, identity) {
				markSuperseded()
				return
			}
			deps.Logf("official vulnerability scan failed for server %q: %v", server.Name, scanErr)
			for _, pkg := range packages {
				if !s.updatePendingPackageCVEState(server.Name, identity, pkg, "unavailable", []string{}) {
					return
				}
			}
			if jm := deps.CurrentJobManager(); jm != nil && strings.TrimSpace(jobID) != "" {
				status := jobs.StatusFailed
				phase := jobs.PhaseComplete
				summary := "Official vulnerability data unavailable"
				errorClass := "vulnerability_data"
				meta := jobs.MarshalJSON(map[string]any{"error": scanErr.Error()})
				_ = jm.Transition(jobID, jobs.Intent{
					Status:     &status,
					Phase:      &phase,
					Summary:    &summary,
					ErrorClass: &errorClass,
					MetaJSON:   &meta,
				})
			}
			return
		}
		if err := cveCtx.Err(); err != nil {
			markInterrupted(err)
			return
		}
		for _, update := range scannedUpdates {
			if update.CVEState == "skipped" {
				continue
			}
			accepted, persistErr := s.updatePendingPackageVulnerabilityAssessment(cveCtx, server.Name, identity, update)
			if persistErr != nil {
				if err := cveCtx.Err(); err != nil {
					markInterrupted(err)
					return
				}
				deps.Logf("retain approval vulnerability findings for %q: %v", server.Name, persistErr)
				if jm := deps.CurrentJobManager(); jm != nil && jobID != "" {
					status, phase, summary, class := jobs.StatusFailed, jobs.PhaseComplete, "Unable to retain installed vulnerability findings", "persistence"
					_ = jm.Transition(jobID, jobs.Intent{Status: &status, Phase: &phase, Summary: &summary, ErrorClass: &class})
				}
				return
			}
			if !accepted {
				if err := cveCtx.Err(); err != nil {
					markInterrupted(err)
					return
				}
				if jm := deps.CurrentJobManager(); jm != nil && strings.TrimSpace(jobID) != "" {
					status := jobs.StatusCancelled
					phase := jobs.PhaseComplete
					summary := "Pending update state changed before CVE enrichment finished"
					_ = jm.Transition(jobID, jobs.Intent{
						Status:  &status,
						Phase:   &phase,
						Summary: &summary,
					})
				}
				return
			}
		}
		if err := cveCtx.Err(); err != nil {
			markInterrupted(err)
			return
		}
		if jm := deps.CurrentJobManager(); jm != nil && strings.TrimSpace(jobID) != "" {
			status := jobs.StatusSucceeded
			phase := jobs.PhaseComplete
			summary := "CVE enrichment completed"
			_ = jm.Transition(jobID, jobs.Intent{
				Status:  &status,
				Phase:   &phase,
				Summary: &summary,
			})
		}
	})
}

func (s *Service) serverPendingApproval(serverName string, identity pendingApprovalIdentity) bool {
	deps := s.EnsureDeps()
	if deps.ServerState == nil {
		return false
	}
	snapshot := deps.ServerState.CurrentStatusSnapshot(serverName)
	return identity.matches(snapshot)
}

func (s *Service) updatePendingPackageCVEState(serverName string, identity pendingApprovalIdentity, pkg, state string, cves []string) bool {
	deps := s.EnsureDeps()
	if deps.ServerState == nil {
		return false
	}
	deps.ServerState.Lock()
	defer deps.ServerState.Unlock()
	status := deps.ServerState.StatusMap()[serverName]
	if !identity.matches(status) {
		return false
	}
	updated := false
	for i := range status.PendingUpdates {
		if status.PendingUpdates[i].Package != pkg {
			continue
		}
		status.PendingUpdates[i].CVEState = state
		status.PendingUpdates[i].CVEs = append([]string(nil), cves...)
		status.PendingUpdates[i].CVEFindings = []servers.VulnerabilityFinding{}
		status.PendingUpdates[i].CVECoverage = ""
		status.PendingUpdates[i].CVESource = ""
		status.PendingUpdates[i].CVEScannedAt = ""
		updated = true
	}
	if updated {
		SortPendingUpdates(status.PendingUpdates)
	}
	return true
}

func (s *Service) updatePendingPackageVulnerabilityAssessment(ctx context.Context, serverName string, identity pendingApprovalIdentity, update servers.PendingUpdate) (bool, error) {
	deps := s.EnsureDeps()
	if deps.ServerState == nil {
		return false, nil
	}
	updateSelector := pendingUpdatePackageSelector(update)
	if updateSelector == "" {
		return false, nil
	}
	deps.ServerState.Lock()
	defer deps.ServerState.Unlock()
	status := deps.ServerState.StatusMap()[serverName]
	if !identity.matches(status) {
		return false, nil
	}
	updated := false
	for i := range status.PendingUpdates {
		if pendingUpdatePackageSelector(status.PendingUpdates[i]) != updateSelector || status.PendingUpdates[i].CandidateVersion != update.CandidateVersion || status.PendingUpdates[i].CurrentVersion != update.CurrentVersion {
			continue
		}
		// Admission identity and inventory edits use this same state lock. Retain
		// positive history before publishing an approval-derived alert; neither
		// cancellation nor a later approval generation can erase its watch.
		if deps.RecordApprovalFindings != nil {
			findings := servers.ClonePendingUpdates([]servers.PendingUpdate{update})[0].CVEFindings
			for j := range findings {
				findings[j].Package = updateSelector
				findings[j].InstalledVersion = update.CurrentVersion
				findings[j].CandidateVersion = update.CandidateVersion
				findings[j].LastSeen = update.CVEScannedAt
			}
			if err := ctx.Err(); err != nil {
				return false, err
			}
			if err := deps.RecordApprovalFindings(ctx, serverName, findings); err != nil {
				return false, err
			}
		}
		status.PendingUpdates[i] = servers.ClonePendingUpdates([]servers.PendingUpdate{update})[0]
		updated = true
	}
	if updated {
		SortPendingUpdates(status.PendingUpdates)
	}
	return updated, nil
}
