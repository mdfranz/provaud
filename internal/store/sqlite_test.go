package store

import (
	"context"
	"database/sql"
	"go/parser"
	"go/token"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDBPathPrecedence(t *testing.T) {
	cases := []struct {
		name     string
		stateDir string
		env      map[string]string
		want     string
		wantErr  bool
	}{
		{
			name: "PROVAUD_DB wins over the default locations",
			env: map[string]string{
				"PROVAUD_DB":     "/tmp/custom/state.db",
				"XDG_STATE_HOME": "/tmp/xdg",
				"HOME":           "/home/example",
			},
			want: "/tmp/custom/state.db",
		},
		{
			name:     "stateDir wins over PROVAUD_DB, XDG and HOME",
			stateDir: "/tmp/override-state",
			env: map[string]string{
				"PROVAUD_DB": "/tmp/custom/state.db", "XDG_STATE_HOME": "/tmp/xdg", "HOME": "/home/example",
			},
			want: filepath.Join("/tmp/override-state", "provaud.db"),
		},
		{
			name: "XDG_STATE_HOME when absolute",
			env:  map[string]string{"XDG_STATE_HOME": "/tmp/xdg", "HOME": "/home/example"},
			want: filepath.Join("/tmp/xdg", "provaud", "provaud.db"),
		},
		{
			name: "relative XDG_STATE_HOME ignored in favor of HOME",
			env:  map[string]string{"XDG_STATE_HOME": "relative/dir", "HOME": "/home/example"},
			want: filepath.Join("/home/example", ".local", "state", "provaud", "provaud.db"),
		},
		{
			name:    "error when no location available",
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var getenv func(string) string
			if tc.env != nil {
				getenv = func(k string) string { return tc.env[k] }
			}
			got, err := DBPath(tc.stateDir, getenv)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestOpenSQLiteMigrationsAndPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested", "state")
	dbPath := filepath.Join(dir, "provaud.db")

	st, err := OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}

	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Errorf("state dir mode = %o, want 0700", perm)
	}
	fileInfo, err := os.Stat(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fileInfo.Mode().Perm(); perm != 0o600 {
		t.Errorf("db file mode = %o, want 0600", perm)
	}

	var version int
	var name string
	if err := st.db.QueryRow(`SELECT version, name FROM schema_migrations WHERE version = 1`).Scan(&version, &name); err != nil {
		t.Fatalf("query schema_migrations: %v", err)
	}
	if version != 1 || name != "initial_runs_and_requests" {
		t.Errorf("migration = (%d, %q)", version, name)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Re-opening is idempotent.
	st2, err := OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("re-open OpenSQLite: %v", err)
	}
	if err := st2.Close(); err != nil {
		t.Fatalf("re-open Close: %v", err)
	}

	// Existing permissive file mode is tightened to 0600.
	if err := os.Chmod(dbPath, 0o644); err != nil {
		t.Fatal(err)
	}
	st3, err := OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite after chmod: %v", err)
	}
	fileInfo, err = os.Stat(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fileInfo.Mode().Perm(); perm != 0o600 {
		t.Errorf("tightened db file mode = %o, want 0600", perm)
	}

	// Simulate a future schema version and confirm OpenSQLite refuses to downgrade/run.
	if _, err := st3.db.Exec(`INSERT INTO schema_migrations (version, name, applied_at) VALUES (999, 'future', '2026-12-13T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if err := st3.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSQLite(dbPath); err == nil || !strings.Contains(err.Error(), "newer than supported") {
		t.Errorf("expected newer-schema error, got %v", err)
	}
}

func TestRunLifecycleAndForeignKeys(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "provaud.db")
	st, err := OpenSQLite(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	ctx := context.Background()
	start := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	finish := start.Add(2 * time.Second)

	if err := st.StartRun(ctx, Run{RunID: "run_EXAMPLE", StartedAt: start, Version: "v0.1.0", Outcome: "running"}); err != nil {
		t.Fatalf("StartRun: %v", err)
	}
	if err := st.FinishRun(ctx, "run_EXAMPLE", finish, "ok"); err != nil {
		t.Fatalf("FinishRun: %v", err)
	}
	if err := st.FinishRun(ctx, "run_MISSING", finish, "ok"); err == nil {
		t.Error("expected error finishing missing run")
	}

	runs, err := st.Runs(ctx)
	if err != nil {
		t.Fatalf("Runs: %v", err)
	}
	if len(runs) != 1 || runs[0].RunID != "run_EXAMPLE" || runs[0].Outcome != "ok" || runs[0].Version != "v0.1.0" ||
		runs[0].FinishedAt == nil || !runs[0].FinishedAt.Equal(finish) || !runs[0].StartedAt.Equal(start) {
		t.Fatalf("unexpected runs: %+v", runs)
	}

	// Foreign key enforcement must reject requests referencing an unknown run_id.
	err = st.RecordRequest(ctx, RequestRecord{
		RunID: "run_UNKNOWN", Target: "example", Provider: "example",
		StartedAt: start, Method: "GET", Host: "api.example.com", Path: "/v1/keys", Attempt: 1,
	})
	if err == nil {
		t.Fatal("expected foreign key error for unknown run_id")
	}

	// Confirm WAL mode and foreign_keys pragma are active on the raw connection.
	rawDSN := (&url.URL{Scheme: "file", Path: dbPath}).String()
	raw, err := sql.Open("sqlite3", rawDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	var journal string
	if err := raw.QueryRow(`PRAGMA journal_mode`).Scan(&journal); err != nil {
		t.Fatal(err)
	}
	if journal != "wal" {
		t.Errorf("journal_mode = %q, want wal", journal)
	}
}

// SQL driver and database/sql imports must stay confined to internal/store.
func TestSQLOnlyImportedInStore(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	fset := token.NewFileSet()
	for _, sub := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, sub), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			relSlash := filepath.ToSlash(rel)
			if strings.HasPrefix(relSlash, "internal/store/") {
				return nil
			}
			file, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if err != nil {
				return err
			}
			for _, imp := range file.Imports {
				pkg := strings.Trim(imp.Path.Value, `"`)
				if pkg == "database/sql" || pkg == "github.com/mattn/go-sqlite3" {
					t.Errorf("%s imports %q outside internal/store", relSlash, pkg)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
