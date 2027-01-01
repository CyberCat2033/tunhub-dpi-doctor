package history

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"tunhub-dpi-doctor/internal/probe"
)

func TestStoreSaveListGetAndPrune(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "reports")
	st := NewStore(dir)

	base := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 23; i++ {
		ts := base.Add(time.Duration(i) * time.Minute)
		id := fmt.Sprintf("%s-%08x", ts.Format("20060102T150405Z"), i)
		err := st.Save(&probe.Report{
			ID:          id,
			Timestamp:   ts,
			Preset:      "ru",
			PresetLabel: "Russia · TSPU",
			Score:       70 + (i % 10),
			ScoreLabel:  "Selective DPI",
			Route:       probe.RouteStatus{Mode: "direct"},
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	list, err := st.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != maxStoredReports {
		t.Fatalf("expected %d pruned reports, got %d", maxStoredReports, len(list))
	}
	if list[0].ID <= list[1].ID {
		t.Fatalf("expected newest-first ordering, got %s then %s", list[0].ID, list[1].ID)
	}

	raw, err := st.Get(list[0].ID)
	if err != nil || len(raw) == 0 {
		t.Fatalf("Get failed: %v", err)
	}
	if _, err := st.Get("../escape"); err == nil {
		t.Fatal("accepted path traversal report ID")
	}
}

func TestStorePinnedRootAndSymlinkRejection(t *testing.T) {
	base := t.TempDir()
	missing := filepath.Join(base, "not-yet-created")
	stMissing := NewStore(missing)
	if entries, err := stMissing.List(); err != nil || len(entries) != 0 {
		t.Fatalf("List on missing dir = (%v, %v), want empty nil", entries, err)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatal("List created missing directory")
	}

	// Symlinked directory must be rejected by Save, List, and Get.
	realDir := filepath.Join(base, "real")
	if err := os.Mkdir(realDir, 0700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(base, "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	stLink := NewStore(linkDir)
	sampleID := "20261231T120000Z-deadbeef"
	if err := stLink.Save(&probe.Report{ID: sampleID, Timestamp: time.Now().UTC(), Preset: "ru"}); err == nil {
		t.Fatal("Save accepted symlinked report dir")
	}
	if _, err := stLink.List(); err == nil {
		t.Fatal("List accepted symlinked report dir")
	}
	if _, err := stLink.Get(sampleID); err == nil {
		t.Fatal("Get accepted symlinked report dir")
	}

	// Symlinked report file inside a real directory must be skipped by List and rejected by Get.
	stReal := NewStore(realDir)
	victim := filepath.Join(base, "victim.json")
	if err := os.WriteFile(victim, []byte(`{"id":"`+sampleID+`"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(realDir, sampleID+".json")); err != nil {
		t.Fatal(err)
	}
	if entries, err := stReal.List(); err != nil || len(entries) != 0 {
		t.Fatalf("List should skip symlinked report file, got (%v, %v)", entries, err)
	}
	if _, err := stReal.Get(sampleID); err == nil {
		t.Fatal("Get followed symlinked report file")
	}
}
