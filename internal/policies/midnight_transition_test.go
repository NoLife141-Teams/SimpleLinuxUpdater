package policies

import (
	"testing"
	"time"
)

func TestScheduleProjectionAndRecoveryAcrossSkippedMidnight(t *testing.T) {
	loc, err := time.LoadLocation("America/Santiago")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 9, 5, 17, 0, 0, 0, loc)
	s := NewService(ServiceDeps{Now: func() time.Time { return now }, CurrentLocation: func() *time.Location { return loc }})
	p := Policy{Enabled: true, CadenceKind: CadenceDaily, TimeLocal: "03:45"}
	want := time.Date(2026, 9, 6, 3, 45, 0, 0, loc)
	if !s.PolicyDueAt(p, want) {
		t.Fatal("not due")
	}
	next, ok := s.nextScheduleProjectionOccurrenceLocal(p, now, nil)
	if !ok || !next.Equal(want) {
		t.Errorf("next = %v, want %v", next, want)
	}
	r := newPreviewResponse()
	s.projectPolicyPreviewOccurrences(p, []PreviewServer{{}}, nil, &r)
	if len(r.UpcomingOccurrences) == 0 {
		t.Fatal("missing preview")
	}
	if r.UpcomingOccurrences[0].ScheduledForUTC != want.UTC().Format(DefaultTimestampLayout) {
		t.Errorf("preview = %v, want %v", r.UpcomingOccurrences[0].ScheduledForUTC, want.UTC())
	}
	p.ID = 1
	s2 := NewService(ServiceDeps{CurrentLocation: func() *time.Location { return loc }, ListPolicies: func() ([]Policy, error) { return []Policy{p}, nil }})
	slots, err := s2.latestMissedScheduledSlots(now.UTC(), want.UTC().Add(15*time.Minute))
	if err != nil || len(slots) != 1 {
		t.Errorf("missed slots = %d, want 1, err=%v", len(slots), err)
	}
}
