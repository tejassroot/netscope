package history

import (
	"testing"
	"time"

	"github.com/tejassroot/netscope/internal/model"
)

func TestStoreLifecycleAndDiff(t *testing.T) {
	store := NewStore(t.TempDir())
	t1 := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	t2 := t1.Add(10 * time.Minute)

	base := &model.ScanResult{
		ID:        "20261209T080000Z_10.0.0.0_a1b2",
		CreatedAt: t1,
		Mode:      "fast",
		Profile:   "quick",
		Targets:   []string{"10.0.0.0/24"},
		Hosts: []model.Host{
			{
				IP:     "10.0.0.10",
				Status: "up",
				Ports: []model.Port{
					{Number: 22, Protocol: "tcp", State: "open", Service: "ssh", Version: "9.0"},
					{Number: 80, Protocol: "tcp", State: "open", Service: "http"},
				},
			},
			{
				IP:     "10.0.0.20",
				Status: "up",
				Ports:  []model.Port{{Number: 443, Protocol: "tcp", State: "open", Service: "https"}},
			},
		},
	}

	curr := &model.ScanResult{
		ID:        "20261209T081000Z_10.0.0.0_c3d4",
		CreatedAt: t2,
		Mode:      "fast",
		Profile:   "quick",
		Targets:   []string{"10.0.0.0/24"},
		Hosts: []model.Host{
			{
				IP:     "10.0.0.10",
				Status: "up",
				Ports: []model.Port{
					{Number: 22, Protocol: "tcp", State: "open", Service: "ssh", Version: "9.6"},
					{Number: 8080, Protocol: "tcp", State: "open", Service: "http-proxy"},
				},
			},
			{
				IP:     "10.0.0.30",
				Status: "up",
				Ports:  []model.Port{{Number: 5432, Protocol: "tcp", State: "open", Service: "postgresql"}},
			},
		},
	}

	if _, err := store.Save(base); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Save(curr); err != nil {
		t.Fatal(err)
	}

	list, err := store.List()
	if err != nil || len(list) != 2 {
		t.Fatalf("expected 2 entries, got %d (err=%v)", len(list), err)
	}
	if list[0].ID != curr.ID {
		t.Fatalf("expected newest scan first, got %s", list[0].ID)
	}

	latest, err := store.Load("latest", nil)
	if err != nil || latest.ID != curr.ID {
		t.Fatalf("expected latest=%s, got %+v (err=%v)", curr.ID, latest, err)
	}

	matched, err := store.FindLatestForTargets([]string{"10.0.0.0/24"}, curr.ID)
	if err != nil || matched == nil || matched.ID != base.ID {
		t.Fatalf("expected FindLatestForTargets to return base=%s, got %+v", base.ID, matched)
	}

	diff := Diff(base, curr)
	if diff.Summary.AddedHosts != 1 || diff.Summary.RemovedHosts != 1 || diff.Summary.ModifiedHosts != 1 {
		t.Fatalf("unexpected diff host summary: %+v", diff.Summary)
	}
	if diff.Summary.NewOpenPorts != 2 || diff.Summary.ClosedPorts != 2 || diff.Summary.ChangedServices != 1 {
		t.Fatalf("unexpected diff port summary: %+v", diff.Summary)
	}

	if _, err := store.Delete(base.ID[:15]); err != nil {
		t.Fatalf("Delete by prefix failed: %v", err)
	}
}

func TestStorePathTraversalRejectedAndDownUpCounters(t *testing.T) {
	store := NewStore(t.TempDir())
	for _, badID := range []string{"../escape", "sub/dir", "..", "a\\b"} {
		if _, err := store.Save(&model.ScanResult{ID: badID}); err == nil {
			t.Fatalf("expected error for unsafe scan ID %q", badID)
		}
	}

	base := &model.ScanResult{
		ID: "base-1",
		Hosts: []model.Host{
			{IP: "10.0.0.1", Status: "down", Ports: nil},
			{IP: "10.0.0.2", Status: "up", Ports: []model.Port{{Number: 80, Protocol: "tcp", State: "open"}}},
		},
	}
	curr := &model.ScanResult{
		ID: "curr-1",
		Hosts: []model.Host{
			{IP: "10.0.0.1", Status: "up", Ports: []model.Port{{Number: 22, Protocol: "tcp", State: "open"}}},
			{IP: "10.0.0.2", Status: "down", Ports: nil},
		},
	}
	d := Diff(base, curr)
	if d.Summary.AddedHosts != 1 || d.Summary.NewOpenPorts != 1 || d.Summary.RemovedHosts != 1 || d.Summary.ClosedPorts != 1 {
		t.Fatalf("unexpected down<->up diff summary: %+v", d.Summary)
	}
}
