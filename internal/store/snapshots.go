// Package store persists local audit history.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/mdfranz/provaud/internal/model"
)

const (
	minSnapshotVersion = 1
	snapshotVersion    = 2
	snapshotSuffix     = ".snapshot.json"
)

// Snapshot holds the normalized keys, principals and coverage observed in one audit.
type Snapshot struct {
	Version      int                 `json:"version"`
	OrgID        string              `json:"org_id,omitempty"`
	GeneratedAt  time.Time           `json:"generated_at"`
	Partial      bool                `json:"partial"`
	WorkspaceIDs []string            `json:"workspace_ids"`
	Keys         []model.SnapshotKey `json:"keys"`
	Principals   []model.Principal   `json:"principals,omitempty"`
}

// Snapshots is the private history directory for a provider and target.
type Snapshots struct{ dir string }

// OpenSnapshots selects a target's snapshot history.
func OpenSnapshots(stateDir, provider, target string) (Snapshots, error) {
	for _, name := range []string{provider, target} {
		if !filepath.IsLocal(name) || name == "." || filepath.Base(name) != name {
			return Snapshots{}, errors.New("invalid provider or target name for snapshot history")
		}
	}
	return Snapshots{dir: filepath.Join(stateDir, "snapshots", provider, target)}, nil
}

// Latest reads the most recently published snapshot, if there is one.
func (s Snapshots) Latest() (*Snapshot, error) {
	entries, err := os.ReadDir(s.dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("list snapshot history: %w", err)
	}
	// ReadDir sorts by name. Snapshot names start with their UTC publish time.
	for _, entry := range slices.Backward(entries) {
		if !entry.Type().IsRegular() || !strings.HasSuffix(entry.Name(), snapshotSuffix) {
			continue
		}
		body, err := os.ReadFile(filepath.Join(s.dir, entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("read previous snapshot: %w", err)
		}
		var snapshot Snapshot
		if err := json.Unmarshal(body, &snapshot); err != nil {
			return nil, fmt.Errorf("decode previous snapshot: %w", err)
		}
		if snapshot.Version < minSnapshotVersion || snapshot.Version > snapshotVersion || snapshot.Keys == nil || snapshot.WorkspaceIDs == nil || snapshot.GeneratedAt.IsZero() {
			return nil, errors.New("previous snapshot has an unsupported version or missing data")
		}
		return &snapshot, nil
	}
	return nil, nil
}

// Save atomically publishes a private snapshot. Each run gets its own file so
// concurrent runs can never overwrite each other's history.
func (s Snapshots) Save(snapshot Snapshot) error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return fmt.Errorf("create snapshot directory: %w", err)
	}
	f, err := os.CreateTemp(s.dir, ".snapshot-*") // 0600 before umask
	if err != nil {
		return fmt.Errorf("create temporary snapshot: %w", err)
	}
	temp := f.Name()
	defer func() {
		_ = f.Close()
		_ = os.Remove(temp)
	}()
	snapshot.Version = snapshotVersion
	if err := json.NewEncoder(f).Encode(snapshot); err != nil {
		return fmt.Errorf("encode snapshot: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync snapshot: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close snapshot: %w", err)
	}
	stamp := time.Now().UTC().Format("20060102T150405.000000000Z")
	suffix := strings.TrimPrefix(filepath.Base(temp), ".snapshot-")
	name := filepath.Join(s.dir, stamp+"-"+suffix+snapshotSuffix)
	if err := os.Rename(temp, name); err != nil {
		return fmt.Errorf("publish snapshot: %w", err)
	}
	return nil
}
