package indexing

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
	"time"

	dbsql "github.com/gtsteffaniak/filebrowser/backend/internal/database/sql"
	"github.com/gtsteffaniak/filebrowser/backend/pkg/indexing/iteminfo"
	"github.com/gtsteffaniak/filebrowser/backend/pkg/settings"
)

func newRealDirIndex(t *testing.T, name string, root string) *Index {
	t.Helper()
	if indexDB == nil {
		var err error
		indexDB, _, err = dbsql.NewIndexDB("test_watcher_db", "OFF", 1000, 32, false)
		if err != nil {
			t.Fatalf("Failed to create test database: %v", err)
		}
	}
	// Clean any rows left by a previous run for this source.
	if err := indexDB.DeleteItem(name, "/", true); err != nil {
		t.Fatalf("cleanup DeleteItem: %v", err)
	}
	return &Index{
		Source: settings.Source{
			Name:   name,
			Path:   root,
			Config: settings.SourceConfig{UseLogicalSize: true},
		},
		db:                  indexDB,
		scanUpdatedPaths:    make(map[string]bool),
		folderSizes:         make(map[string]uint64),
		folderSizesUnsynced: make(map[string]struct{}),
	}
}

func writeTestFile(t *testing.T, path string, size int) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, make([]byte, size), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestHasHiddenSegment(t *testing.T) {
	tests := map[string]bool{
		"/":                   false,
		"/a/b.txt":            false,
		"/a.b/c":              false,
		"/.git/config":        true,
		"/proj/.git/":         true,
		"/proj/.env":          true,
		"/proj/sub/file.txt/": false,
	}
	for path, want := range tests {
		if got := HasHiddenSegment(path); got != want {
			t.Errorf("HasHiddenSegment(%q) = %v, want %v", path, got, want)
		}
	}
}

// Hidden items stay out of a listing that does not ask for them, but the
// directory size still includes them.
func TestGetDirInfoCore_HiddenCountsTowardSize(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "visible.txt"), 10)
	writeTestFile(t, filepath.Join(root, ".hidden.txt"), 30)
	idx := newRealDirIndex(t, "test_hidden_size", root)

	dir, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	stat, err := dir.Stat()
	if err != nil {
		t.Fatal(err)
	}

	listing, _, err := idx.GetDirInfoCore(dir, stat, "/", Options{ShowHidden: false}, nil)
	if err != nil {
		t.Fatalf("GetDirInfoCore: %v", err)
	}
	if len(listing.Files) != 1 || listing.Files[0].Name != "visible.txt" {
		t.Errorf("expected only visible.txt listed, got %d files", len(listing.Files))
	}
	if listing.Size != 40 {
		t.Errorf("expected size 40 including the hidden file, got %d", listing.Size)
	}
}

// A recursive refresh counts files inside hidden folders.
func TestRefreshDirectory_CountsHiddenFolders(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "proj", "main.go"), 100)
	writeTestFile(t, filepath.Join(root, "proj", ".git", "objects", "pack"), 900)
	idx := newRealDirIndex(t, "test_hidden_tree", root)

	if err := idx.RefreshDirectory("/", true); err != nil {
		t.Fatalf("RefreshDirectory: %v", err)
	}
	for path, want := range map[string]uint64{"/proj/.git/": 900, "/proj/": 1000, "/": 1000} {
		if got, _ := idx.GetFolderSize(path); got != want {
			t.Errorf("size of %s = %d, want %d", path, got, want)
		}
	}
}

func TestPlanWatchRefresh(t *testing.T) {
	set := func(paths ...string) map[string]struct{} {
		m := make(map[string]struct{})
		for _, p := range paths {
			m[p] = struct{}{}
		}
		return m
	}
	b := &watchBatch{
		// "/new/" and its child were created; "/old/deep/" got a file; the
		// parents of the created folders are dirty from the create events.
		added: set("/new/", "/new/child/", "/old/fresh/"),
		dirty: set("/", "/new/", "/new/child/", "/old/", "/old/deep/", "/old/fresh/"),
	}
	recursive, shallow := planWatchRefresh(b)
	if want := []string{"/new/", "/old/fresh/"}; !reflect.DeepEqual(recursive, want) {
		t.Errorf("recursive = %v, want %v", recursive, want)
	}
	if want := []string{"/old/deep/", "/old/", "/"}; !reflect.DeepEqual(shallow, want) {
		t.Errorf("shallow = %v, want %v", shallow, want)
	}
}

// Changes made directly on disk reach folder sizes without a scan.
func TestWatcher_AppliesExternalChanges(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("watcher is linux only")
	}
	oldQuiet, oldMax := watchQuietPeriod, watchMaxDelay
	watchQuietPeriod, watchMaxDelay = 100*time.Millisecond, time.Second
	defer func() { watchQuietPeriod, watchMaxDelay = oldQuiet, oldMax }()

	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "docs", "a.txt"), 10)
	idx := newRealDirIndex(t, "test_watcher", root)
	idx.Config.Watch = true
	idx.schedulerStop = make(chan struct{})
	defer close(idx.schedulerStop)
	if err := idx.RefreshDirectory("/", true); err != nil {
		t.Fatalf("RefreshDirectory: %v", err)
	}
	idx.startWatcher()

	waitForSize := func(path string, want uint64) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		var got uint64
		for time.Now().Before(deadline) {
			if got, _ = idx.GetFolderSize(path); got == want {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("size of %s = %d, want %d", path, got, want)
	}
	waitForSize("/", 10)
	time.Sleep(300 * time.Millisecond) // let the watches register

	// A file added to an existing folder.
	writeTestFile(t, filepath.Join(root, "docs", "b.txt"), 20)
	waitForSize("/docs/", 30)
	waitForSize("/", 30)

	// A new folder tree, including a hidden folder.
	writeTestFile(t, filepath.Join(root, "repo", ".git", "pack"), 500)
	writeTestFile(t, filepath.Join(root, "repo", "src", "main.go"), 70)
	waitForSize("/repo/", 570)
	waitForSize("/", 600)

	// A file added inside the new tree after it was first indexed.
	writeTestFile(t, filepath.Join(root, "repo", "src", "util.go"), 30)
	waitForSize("/repo/src/", 100)
	waitForSize("/", 630)

	// A folder moved within the source keeps its size and stays watched.
	if err := os.Rename(filepath.Join(root, "repo"), filepath.Join(root, "docs", "repo")); err != nil {
		t.Fatal(err)
	}
	waitForSize("/docs/", 630)
	waitForSize("/", 630)
	if _, ok := idx.GetFolderSize("/repo/"); ok {
		t.Errorf("expected /repo/ to be forgotten after the move")
	}
	writeTestFile(t, filepath.Join(root, "docs", "repo", "src", "more.go"), 5)
	waitForSize("/", 635)

	// Deleting a file and then a whole folder.
	if err := os.Remove(filepath.Join(root, "docs", "a.txt")); err != nil {
		t.Fatal(err)
	}
	waitForSize("/", 625)
	if err := os.RemoveAll(filepath.Join(root, "docs", "repo")); err != nil {
		t.Fatal(err)
	}
	waitForSize("/docs/", 20)
	waitForSize("/", 20)

	// A folder the index has not seen yet still passes its size up.
	idx.folderSizesMu.Lock()
	delete(idx.folderSizes, "/docs/")
	idx.folderSizesMu.Unlock()
	writeTestFile(t, filepath.Join(root, "docs", "c.txt"), 7)
	waitForSize("/docs/", 27)
	waitForSize("/", 27)
}

// Hidden rows are left out before the result limit is applied.
func TestSearchParsed_HideHidden(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "proj", "needle.txt"), 1)
	writeTestFile(t, filepath.Join(root, "proj", ".git", "needle.idx"), 1)
	writeTestFile(t, filepath.Join(root, "proj", ".needle.cfg"), 1)
	idx := newRealDirIndex(t, "test_search_hidden", root)
	if err := idx.RefreshDirectory("/", true); err != nil {
		t.Fatalf("RefreshDirectory: %v", err)
	}

	opts := iteminfo.ParseSearch("needle")
	if got := idx.SearchParsed(opts, "/", "hidden-all", false, 10, 0, 0, false); len(got) != 3 {
		t.Fatalf("expected 3 results with hidden items, got %d", len(got))
	}
	opts.HideHidden = true
	got := idx.SearchParsed(opts, "/", "hidden-off", false, 1, 0, 0, false)
	if len(got) != 1 || got[0].Path != "/proj/needle.txt" {
		t.Fatalf("expected only /proj/needle.txt, got %+v", got)
	}
	// A scope that is itself under a hidden folder still returns its visible items.
	got = idx.SearchParsed(opts, "/proj/.git/", "hidden-scope", false, 10, 0, 0, false)
	if len(got) != 1 || got[0].Path != "/proj/.git/needle.idx" {
		t.Fatalf("expected /proj/.git/needle.idx inside a hidden scope, got %+v", got)
	}
}
