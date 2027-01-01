// Package history persists bounded diagnostic reports in ~/.cache/tunhub-dpi-doctor/reports.
package history

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"tunhub-dpi-doctor/internal/localfs"
	"tunhub-dpi-doctor/internal/probe"
)

const (
	maxStoredReports = 20
	maxReportBytes   = 2 << 20
)

var reReportID = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$`)

type Entry struct {
	ID          string    `json:"id"`
	Timestamp   time.Time `json:"timestamp"`
	Preset      string    `json:"preset"`
	PresetLabel string    `json:"presetLabel"`
	Score       int       `json:"score"`
	ScoreLabel  string    `json:"scoreLabel"`
	RouteMode   string    `json:"routeMode"`
	MockMode    bool      `json:"mockMode,omitempty"`
}

type Store struct {
	dir string
	mu  sync.Mutex
}

// DefaultDir returns ~/.cache/tunhub-dpi-doctor/reports.
func DefaultDir() (string, error) {
	home, err := localfs.Home()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".cache/tunhub-dpi-doctor/reports"), nil
}

func NewStore(dir string) *Store {
	return &Store{dir: dir}
}

func (s *Store) Save(report *probe.Report) error {
	if s == nil || s.dir == "" || report == nil || !reReportID.MatchString(report.ID) {
		return errors.New("invalid report")
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	if len(data) > maxReportBytes {
		return errors.New("report too large")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	root, err := localfs.PrivateDir(s.dir)
	if err != nil {
		return err
	}
	defer root.Close()

	if err := localfs.Write(root, report.ID+".json", data); err != nil {
		return err
	}
	s.pruneLocked(root)
	return nil
}

func (s *Store) List() ([]Entry, error) {
	if s == nil || s.dir == "" {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	root, err := localfs.OpenPrivateDir(s.dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer root.Close()

	names, err := listReportFiles(root)
	if err != nil {
		return nil, err
	}
	entries := make([]Entry, 0, len(names))
	for _, name := range names {
		raw, readErr := localfs.Read(root, name, maxReportBytes)
		if readErr != nil {
			continue
		}
		var rep probe.Report
		if json.Unmarshal(raw, &rep) != nil {
			continue
		}
		entries = append(entries, Entry{
			ID:          rep.ID,
			Timestamp:   rep.Timestamp,
			Preset:      rep.Preset,
			PresetLabel: rep.PresetLabel,
			Score:       rep.Score,
			ScoreLabel:  rep.ScoreLabel,
			RouteMode:   rep.Route.Mode,
			MockMode:    rep.MockMode,
		})
	}
	return entries, nil
}

func (s *Store) Get(id string) ([]byte, error) {
	if s == nil || s.dir == "" || !reReportID.MatchString(id) {
		return nil, errors.New("invalid report id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	root, err := localfs.OpenPrivateDir(s.dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return localfs.Read(root, id+".json", maxReportBytes)
}

func (s *Store) pruneLocked(root *os.Root) {
	names, err := listReportFiles(root)
	if err != nil || len(names) <= maxStoredReports {
		return
	}
	for _, old := range names[maxStoredReports:] {
		_ = root.Remove(old)
	}
}

func listReportFiles(root *os.Root) ([]string, error) {
	f, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	items, err := f.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, it := range items {
		if it.IsDir() || !strings.HasSuffix(it.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(it.Name(), ".json")
		if reReportID.MatchString(id) {
			names = append(names, it.Name())
		}
	}
	// Report IDs begin with UTC ISO timestamp -> reverse lexical sort puts newest first.
	slices.Sort(names)
	slices.Reverse(names)
	return names, nil
}
