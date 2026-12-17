package policies

import (
	"strings"
	"time"

	"debian-updater/internal/servers"
)

const (
	ScheduleProjectionStateScheduled = "scheduled"

	NoRunScopeGlobal = "global"
	NoRunScopePolicy = "policy"
)

type projectedScheduleCandidate struct {
	policy         Policy
	scheduledLocal time.Time
	scheduledUTC   string
	summary        string
	reason         string
}

// ProjectRestoreResumption binds the projection to the matching configuration
// read for this review. Scheduler recovery initializes its own revision schema.
func (s *Service) ProjectRestoreResumption(req ScheduleProjectionRequest) (ScheduleProjection, string, error) {
	if req.Servers == nil {
		req.Servers = []servers.Server{}
	}
	snapshot, err := s.captureSchedulerRecoverySnapshot(req.Servers)
	if err != nil {
		return ScheduleProjection{}, "", err
	}
	fingerprint, err := snapshot.fingerprint()
	if err != nil {
		return ScheduleProjection{}, "", err
	}
	projection, err := snapshot.bind(s).ProjectSchedule(req)
	return projection, fingerprint, err
}

func (s *Service) ProjectSchedule(req ScheduleProjectionRequest) (ScheduleProjection, error) {
	deps := s.EnsureDeps()
	now := req.Now
	if now.IsZero() {
		now = deps.Now()
	}
	serverList := append([]servers.Server(nil), req.Servers...)
	if len(serverList) == 0 && deps.SnapshotServers != nil {
		serverList = append([]servers.Server(nil), deps.SnapshotServers()...)
	}
	projection := ScheduleProjection{Servers: map[string]ServerScheduleProjection{}}
	for _, server := range serverList {
		projection.Servers[server.Name] = ServerScheduleProjection{}
	}

	policyList := []Policy{}
	if deps.ListPolicies != nil {
		loaded, err := deps.ListPolicies()
		if err != nil {
			return ScheduleProjection{}, err
		}
		policyList = loaded
	}
	overrides := map[int64]map[string]bool{}
	if deps.LoadOverrides != nil {
		loaded, err := deps.LoadOverrides()
		if err != nil {
			return ScheduleProjection{}, err
		}
		if loaded != nil {
			overrides = loaded
		}
	}
	globalBlackouts := []BlackoutWindow{}
	if deps.LoadGlobalBlackouts != nil {
		loaded, err := deps.LoadGlobalBlackouts()
		if err != nil {
			return ScheduleProjection{}, err
		}
		globalBlackouts = loaded
	}

	loc := deps.CurrentLocation()
	if loc == nil {
		loc = time.UTC
	}
	for _, server := range serverList {
		item := projection.Servers[server.Name]
		item.NoRun = s.projectNoRunWindow(server, policyList, overrides, globalBlackouts, now.In(loc))
		projection.Servers[server.Name] = item
	}

	runLimit := req.RunLimit
	if runLimit <= 0 {
		runLimit = DefaultRunsLimit
	}
	if deps.ListRuns != nil {
		runs, err := deps.ListRuns(runLimit)
		if err != nil {
			return ScheduleProjection{}, err
		}
		s.mergePersistedScheduleRuns(projection.Servers, runs, now)
	}
	if err := s.mergeProjectedScheduleRuns(projection.Servers, serverList, policyList, overrides, globalBlackouts, now.In(loc)); err != nil {
		return ScheduleProjection{}, err
	}
	if err := s.projectAcceptedOccurrences(projection.Servers, serverList, overrides, globalBlackouts, now.In(loc).Truncate(time.Minute)); err != nil {
		return ScheduleProjection{}, err
	}
	for _, server := range serverList {
		if server.Disabled {
			projection.Servers[server.Name] = ServerScheduleProjection{}
		}
	}
	return projection, nil
}

func (s *Service) projectNoRunWindow(server servers.Server, policyList []Policy, overrides map[int64]map[string]bool, globalBlackouts []BlackoutWindow, localNow time.Time) NoRunWindow {
	if s.BlackoutApplies(localNow, globalBlackouts) {
		return NoRunWindow{Active: true, Scope: NoRunScopeGlobal, Reason: RunReasonBlackout}
	}
	for _, policy := range policyList {
		if !s.PolicyMatchesServer(policy, server, MatchContext{Overrides: overrides}) {
			continue
		}
		if s.BlackoutApplies(localNow, policy.PolicyBlackouts) {
			return NoRunWindow{Active: true, Scope: NoRunScopePolicy, Reason: RunReasonBlackout, PolicyName: policy.Name}
		}
	}
	return NoRunWindow{}
}

func (s *Service) mergePersistedScheduleRuns(result map[string]ServerScheduleProjection, runs []Run, now time.Time) {
	deps := s.EnsureDeps()
	cutoff := now.UTC().Truncate(time.Minute)
	for _, run := range runs {
		scheduled, err := parseScheduleProjectionUTC(run.ScheduledForUTC, deps.TimestampLayout)
		if err != nil || scheduled.Before(cutoff) {
			continue
		}
		current := result[run.ServerName]
		if current.NextRun.ScheduledForUTC != "" {
			currentTime, currentErr := parseScheduleProjectionUTC(current.NextRun.ScheduledForUTC, deps.TimestampLayout)
			if currentErr == nil && !scheduled.Before(currentTime) {
				continue
			}
		}
		current.NextRun = ProjectedScheduleRun{
			State:           ScheduleProjectionStateScheduled,
			PolicyName:      run.PolicyName,
			ScheduledForUTC: run.ScheduledForUTC,
			Status:          run.Status,
			Reason:          run.Reason,
			Summary:         run.Summary,
		}
		result[run.ServerName] = current
	}
}

func (s *Service) mergeProjectedScheduleRuns(result map[string]ServerScheduleProjection, serverList []servers.Server, policyList []Policy, overrides map[int64]map[string]bool, globalBlackouts []BlackoutWindow, localNow time.Time) error {
	deps := s.EnsureDeps()
	localNow = localNow.Truncate(time.Minute)
	runByKey, runsByScope, err := s.loadRolloutHistory(policyList, serverList, overrides, localNow)
	if err != nil {
		return err
	}
	projectedByServer := map[string]projectedScheduleCandidate{}
	for _, server := range serverList {
		for _, policy := range policyList {
			if policy.OnceConsumedAt != "" || canaryUnavailable(policy, serverList, overrides) != "" || !s.PolicyMatchesServer(policy, server, MatchContext{Overrides: overrides}) {
				continue
			}
			if policy.RolloutMode == RolloutCanaryWaves {
				projected, ok := s.nextWaveScheduleProjection(policy, server.Name, serverList, overrides, globalBlackouts, localNow, runByKey, runsByScope)
				if ok && s.projectedScheduleBefore(projected, projectedByServer[server.Name]) {
					projectedByServer[server.Name] = projected
				}
				continue
			}
			slotLocal, ok := s.nextScheduleProjectionOccurrenceLocal(policy, localNow, globalBlackouts)
			if !ok {
				continue
			}
			projected := projectedScheduleCandidate{
				policy:         policy,
				scheduledLocal: slotLocal,
				scheduledUTC:   CanonicalScheduledForUTC(slotLocal, deps.TimestampLayout, deps.CurrentLocation),
			}
			if s.projectedScheduleBefore(projected, projectedByServer[server.Name]) {
				projectedByServer[server.Name] = projected
			}
		}
	}
	for serverName, projected := range projectedByServer {
		if strings.TrimSpace(projected.scheduledUTC) == "" {
			continue
		}
		current := result[serverName]
		if current.NextRun.ScheduledForUTC != "" {
			currentTime, err := parseScheduleProjectionUTC(current.NextRun.ScheduledForUTC, deps.TimestampLayout)
			if err == nil && !currentTime.After(projected.scheduledLocal.UTC()) {
				continue
			}
		}
		current.NextRun = ProjectedScheduleRun{
			State:           ScheduleProjectionStateScheduled,
			PolicyName:      projected.policy.Name,
			ScheduledForUTC: projected.scheduledUTC,
			Status:          ScheduleProjectionStateScheduled,
			Summary:         "Scheduled run pending",
			Reason:          projected.reason,
		}
		if projected.summary != "" {
			current.NextRun.Summary = projected.summary
		}
		result[serverName] = current
	}
	return nil
}

func (s *Service) nextScheduleProjectionOccurrenceLocal(policy Policy, fromLocal time.Time, globalBlackouts []BlackoutWindow) (time.Time, bool) {
	deps := s.EnsureDeps()
	if _, err := ParseTimeLocalMinutes(policy.TimeLocal); err != nil {
		return time.Time{}, false
	}
	loc := fromLocal.Location()
	if loc == nil {
		loc = deps.CurrentLocation()
	}
	if loc == nil {
		loc = time.UTC
	}
	// Anchor calendar arithmetic at noon because some zones skip midnight.
	startDay := time.Date(fromLocal.Year(), fromLocal.Month(), fromLocal.Day(), 12, 0, 0, 0, loc)
	if policy.CadenceKind == CadenceOnce {
		if day, err := time.ParseInLocation("2006-01-02 15:04", policy.DateLocal+" 12:00", loc); err == nil && day.After(startDay) {
			startDay = day
		}
	}
	horizonDays := 14
	if policy.CadenceKind == CadenceMonthly || policy.CadenceKind == CadenceOnce {
		horizonDays = 370
	}
	for offset := 0; offset <= horizonDays; offset++ {
		day := startDay.AddDate(0, 0, offset)
		if !policyCadenceMatchesDay(policy, day) {
			continue
		}
		slot, occurrenceOK := s.policySlotForDay(policy, day)
		if !occurrenceOK {
			continue
		}
		if slot.Before(fromLocal) {
			continue
		}
		if !s.PolicyDueAt(policy, slot) {
			continue
		}
		if s.BlackoutApplies(slot, globalBlackouts) || s.BlackoutApplies(slot, policy.PolicyBlackouts) {
			continue
		}
		return slot, true
	}
	return time.Time{}, false
}

func (s *Service) projectedScheduleBefore(candidate, current projectedScheduleCandidate) bool {
	if current.scheduledUTC == "" {
		return true
	}
	candidateUTC := candidate.scheduledLocal.UTC()
	currentUTC := current.scheduledLocal.UTC()
	if !candidateUTC.Equal(currentUTC) {
		return candidateUTC.Before(currentUTC)
	}
	return s.ComparePolicyCandidates(
		ScheduledCandidate{Policy: candidate.policy, ScheduledForUTC: candidate.scheduledUTC},
		ScheduledCandidate{Policy: current.policy, ScheduledForUTC: current.scheduledUTC},
	)
}

func parseScheduleProjectionUTC(raw, layout string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if parsed, err := time.Parse(layout, raw); err == nil {
		return parsed, nil
	}
	return time.Parse(time.RFC3339, raw)
}
