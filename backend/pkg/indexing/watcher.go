package indexing

import (
	stderrors "errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/gtsteffaniak/filebrowser/backend/internal/utils"
	"github.com/gtsteffaniak/go-logger/logger"
)

// Filesystem events are collected per directory and applied once the tree has been
// quiet for watchQuietPeriod. A steady stream of events (a long copy) is still applied
// every watchMaxDelay so sizes move while the copy runs.
var (
	watchQuietPeriod = 2 * time.Second
	watchMaxDelay    = 30 * time.Second
)

// watchBatch is the set of changes collected between two flushes.
type watchBatch struct {
	dirty   map[string]struct{} // index paths of directories whose listing changed
	added   map[string]struct{} // index paths of directories created or moved in
	removed map[string]struct{} // index paths (no trailing slash) deleted or moved away
	resync  bool                // events were lost; re-index the whole source
}

func newWatchBatch() *watchBatch {
	return &watchBatch{
		dirty:   make(map[string]struct{}),
		added:   make(map[string]struct{}),
		removed: make(map[string]struct{}),
	}
}

func (b *watchBatch) empty() bool {
	return len(b.dirty) == 0 && len(b.added) == 0 && len(b.removed) == 0 && !b.resync
}

// dirWatcher keeps the index in step with changes made outside the server (ssh, rsync,
// a network mount) by watching every directory of a source.
type dirWatcher struct {
	idx  *Index
	fs   *fsnotify.Watcher
	root string // real path of the source root, no trailing slash

	mu          sync.Mutex
	batch       *watchBatch
	firstEvent  time.Time // arrival of the oldest event in batch
	watched     map[string]struct{}
	flushing    bool
	limitWarned bool
}

// startWatcher begins watching the source when its config asks for it.
func (idx *Index) startWatcher() {
	if !idx.Config.Watch || idx.mock {
		return
	}
	if runtime.GOOS != "linux" {
		logger.Warningf("[%s] watch is only supported on linux; relying on scheduled scans", idx.Name)
		return
	}
	fsw, err := fsnotify.NewBufferedWatcher(4096)
	if err != nil {
		logger.Errorf("[%s] could not start watcher: %v", idx.Name, err)
		return
	}
	w := &dirWatcher{
		idx:     idx,
		fs:      fsw,
		root:    strings.TrimRight(idx.Path, "/"),
		batch:   newWatchBatch(),
		watched: make(map[string]struct{}),
	}
	if w.root == "" {
		w.root = "/"
	}
	go w.run()
}

func (w *dirWatcher) run() {
	defer w.fs.Close()
	w.watchTree(w.root)
	w.mu.Lock()
	n := len(w.watched)
	w.mu.Unlock()
	logger.Infof("[%s] watching %d directories for changes", w.idx.Name, n)

	timer := time.NewTimer(time.Hour)
	if !timer.Stop() {
		<-timer.C
	}
	flushDone := make(chan struct{}, 1)

	for {
		select {
		case <-w.idx.schedulerStop:
			return
		case ev, ok := <-w.fs.Events:
			if !ok {
				return
			}
			if w.record(ev) {
				w.arm(timer)
			}
		case err, ok := <-w.fs.Errors:
			if !ok {
				return
			}
			if stderrors.Is(err, fsnotify.ErrEventOverflow) {
				logger.Warningf("[%s] watcher lost events; re-indexing the source", w.idx.Name)
				w.mu.Lock()
				w.batch.resync = true
				if w.firstEvent.IsZero() {
					w.firstEvent = time.Now()
				}
				w.mu.Unlock()
				w.arm(timer)
			} else {
				logger.Debugf("[%s] watcher error: %v", w.idx.Name, err)
			}
		case <-timer.C:
			w.mu.Lock()
			if w.flushing || w.batch.empty() {
				w.mu.Unlock()
				continue
			}
			batch := w.batch
			w.batch = newWatchBatch()
			w.firstEvent = time.Time{}
			w.flushing = true
			w.mu.Unlock()
			go func() {
				w.apply(batch)
				flushDone <- struct{}{}
			}()
		case <-flushDone:
			w.mu.Lock()
			w.flushing = false
			pending := !w.batch.empty()
			w.mu.Unlock()
			if pending {
				w.arm(timer)
			}
		}
	}
}

// arm schedules the next flush: after the quiet period, but no later than
// watchMaxDelay after the oldest pending event.
func (w *dirWatcher) arm(timer *time.Timer) {
	w.mu.Lock()
	first := w.firstEvent
	w.mu.Unlock()
	wait := watchQuietPeriod
	if !first.IsZero() {
		if left := time.Until(first.Add(watchMaxDelay)); left < wait {
			wait = left
		}
	}
	if wait < 0 {
		wait = 0
	}
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	timer.Reset(wait)
}

// record files an event into the pending batch and keeps the watch list in step
// with directories that appear or go away. It reports whether anything was recorded.
func (w *dirWatcher) record(ev fsnotify.Event) bool {
	name := filepath.Clean(ev.Name)
	if name == w.root || !w.inRoot(name) {
		return false
	}
	created := ev.Has(fsnotify.Create)
	gone := ev.Has(fsnotify.Remove) || ev.Has(fsnotify.Rename)
	if !created && !gone && !ev.Has(fsnotify.Write) {
		return false // attribute changes do not affect sizes
	}

	isNewDir := false
	if created {
		if info, err := os.Lstat(name); err == nil && info.IsDir() {
			isNewDir = true
			w.watchTree(name)
		}
	}
	if gone {
		w.unwatchTree(name)
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.firstEvent.IsZero() {
		w.firstEvent = time.Now()
	}
	w.batch.dirty[w.indexDir(filepath.Dir(name))] = struct{}{}
	if isNewDir {
		w.batch.added[w.indexDir(name)] = struct{}{}
	}
	if gone {
		w.batch.removed[strings.TrimSuffix(w.indexDir(name), "/")] = struct{}{}
	}
	return true
}

func (w *dirWatcher) inRoot(realPath string) bool {
	if w.root == "/" {
		return true
	}
	return realPath == w.root || strings.HasPrefix(realPath, w.root+"/")
}

// indexDir converts the real path of a directory to its index path (trailing slash).
func (w *dirWatcher) indexDir(realPath string) string {
	rel := filepath.ToSlash(strings.TrimPrefix(realPath, w.root))
	if !strings.HasPrefix(rel, "/") {
		rel = "/" + rel
	}
	return utils.AddTrailingSlashIfNotExists(rel)
}

// watchTree adds a watch for realPath and every directory below it.
func (w *dirWatcher) watchTree(realPath string) {
	_ = filepath.WalkDir(realPath, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.IsDir() {
			return nil
		}
		if path != w.root {
			indexPath := w.indexDir(path)
			if omitList[d.Name()] || w.idx.IsNeverWatchPath(indexPath) ||
				w.idx.ShouldSkip(true, indexPath, IsHidden(path), false, true) {
				return filepath.SkipDir
			}
		}
		if err := w.fs.Add(path); err != nil {
			if stderrors.Is(err, syscall.ENOSPC) {
				w.mu.Lock()
				warned := w.limitWarned
				w.limitWarned = true
				w.mu.Unlock()
				if !warned {
					logger.Warningf("[%s] inotify watch limit reached; raise fs.inotify.max_user_watches. "+
						"Directories without a watch are picked up by scheduled scans", w.idx.Name)
				}
				return filepath.SkipAll
			}
			return nil
		}
		w.mu.Lock()
		w.watched[path] = struct{}{}
		w.mu.Unlock()
		return nil
	})
}

// unwatchTree drops the watches for realPath and everything below it. The kernel
// has already dropped them for deleted directories; for a directory moved away the
// watches would otherwise keep reporting events under the old path.
func (w *dirWatcher) unwatchTree(realPath string) {
	w.mu.Lock()
	if _, isDir := w.watched[realPath]; !isDir {
		// A file, or a directory that never had a watch: nothing below it is watched either.
		w.mu.Unlock()
		return
	}
	var paths []string
	prefix := realPath + "/"
	for p := range w.watched {
		if p == realPath || strings.HasPrefix(p, prefix) {
			paths = append(paths, p)
			delete(w.watched, p)
		}
	}
	w.mu.Unlock()
	for _, p := range paths {
		_ = w.fs.Remove(p)
	}
}

// planWatchRefresh turns a batch into the refreshes to run. Created directories are
// indexed recursively, outermost only. Other changed directories are refreshed one
// level, deepest first, so each refresh reads child sizes that are already current.
func planWatchRefresh(b *watchBatch) (recursive []string, shallow []string) {
	for p := range b.added {
		if !hasAncestorIn(p, b.added) {
			recursive = append(recursive, p)
		}
	}
	sort.Strings(recursive)
	for p := range b.dirty {
		if _, isAdded := b.added[p]; isAdded || hasAncestorIn(p, b.added) {
			continue
		}
		shallow = append(shallow, p)
	}
	sort.Slice(shallow, func(i, j int) bool {
		di, dj := strings.Count(shallow[i], "/"), strings.Count(shallow[j], "/")
		if di != dj {
			return di > dj
		}
		return shallow[i] < shallow[j]
	})
	return recursive, shallow
}

func hasAncestorIn(indexPath string, set map[string]struct{}) bool {
	for p := utils.GetParentDirectoryPath(indexPath); p != ""; p = utils.GetParentDirectoryPath(p) {
		if _, ok := set[utils.AddTrailingSlashIfNotExists(p)]; ok {
			return true
		}
	}
	return false
}

// apply brings the index up to date for one batch.
func (w *dirWatcher) apply(b *watchBatch) {
	idx := w.idx
	if b.resync {
		// Rows and sizes for items deleted while events were lost stay until the next
		// scheduled full scan purges them.
		w.watchTree(w.root)
		if err := idx.RefreshDirectory("/", true); err != nil {
			logger.Debugf("[%s] watcher resync failed: %v", idx.Name, err)
		}
		w.publish()
		return
	}

	for p := range b.removed {
		if _, err := os.Lstat(utils.JoinUnderSourceRoot(idx.Path, p)); err == nil {
			continue // replaced or recreated since the event
		}
		// The event does not say whether the path was a file or a directory.
		idx.DeleteMetadata(p, false, false)
		idx.DeleteMetadata(p, true, true)
		dirPath := p + "/"
		if _, wasDir := idx.GetFolderSize(dirPath); wasDir {
			// Clears the folder's size and takes it off its ancestors.
			_ = idx.RefreshDirectory(dirPath, false)
			idx.forgetFolderSizesUnder(dirPath)
		}
	}

	recursive, shallow := planWatchRefresh(b)
	for _, p := range recursive {
		if err := idx.RefreshDirectory(p, true); err != nil {
			logger.Debugf("[%s] watcher could not index %s: %v", idx.Name, p, err)
		}
	}
	for _, p := range shallow {
		w.refreshUpToKnown(p)
	}
	w.publish()
}

// refreshUpToKnown refreshes a directory one level. A directory the index has not
// seen before stores its size without passing it to its ancestors, so in that case
// the parent is refreshed too, up to the first directory the index already knew.
func (w *dirWatcher) refreshUpToKnown(indexPath string) {
	idx := w.idx
	for p := indexPath; p != ""; {
		_, known := idx.GetFolderSize(p)
		if err := idx.RefreshDirectory(p, false); err != nil {
			logger.Debugf("[%s] watcher could not refresh %s: %v", idx.Name, p, err)
		}
		if known || p == "/" {
			return
		}
		p = utils.GetParentDirectoryPath(p)
		if p != "" {
			p = utils.AddTrailingSlashIfNotExists(p)
		}
	}
}

// publish recomputes the source usage and pushes it to connected clients.
func (w *dirWatcher) publish() {
	if _, err := GetIndexInfo(w.idx.Name, true); err != nil {
		logger.Debugf("[%s] watcher could not refresh usage: %v", w.idx.Name, err)
		return
	}
	_ = w.idx.SendSourceUpdateEvent()
}

// forgetFolderSizesUnder drops cached sizes for folders below a removed directory.
func (idx *Index) forgetFolderSizesUnder(dirPath string) {
	idx.folderSizesMu.Lock()
	defer idx.folderSizesMu.Unlock()
	for p := range idx.folderSizes {
		if strings.HasPrefix(p, dirPath) {
			delete(idx.folderSizes, p)
			delete(idx.folderSizesUnsynced, p)
		}
	}
}
