package state

import (
	"strings"
	"sync"
	"time"

	"github.com/gtsteffaniak/filebrowser/backend/internal/database/users"
	"github.com/gtsteffaniak/filebrowser/backend/internal/utils"
	"github.com/gtsteffaniak/filebrowser/backend/pkg/indexing"
	"github.com/gtsteffaniak/filebrowser/backend/pkg/indexing/iteminfo"
	"github.com/gtsteffaniak/filebrowser/backend/pkg/settings"
)

// A private space is a folder, listed under a source's privatePaths, that is
// refused to everyone by default, its owner included: the username-based checks
// (AccessPermitted, AccessPermittedAtRealPath, CheckChildItemAccess) always deny
// it and leave it out of listings. That covers public shares, API tokens, WebDAV
// and any caller that only knows a username.
//
// It opens for one login session after that session verifies again with a
// passkey or password. The web middleware marks the request's user copy
// (User.PrivateSpaceOpen), and only the *For variants of the checks, which take
// that user, let the request through. Another device of the same account stays
// locked.
//
// The unlock is held in memory and is gone after a restart. It has no fixed
// duration: it lasts while the client that opened it keeps reporting in, and
// ends when the user locks it, leaves the folder, signs out, or the client goes
// silent (a closed tab).

// privateIdleTimeout is how long an unlock survives without a keep-alive from
// the client. The client reports in well inside this window while the private
// space is open, so it only runs out when the tab is closed or loses its
// connection.
const privateIdleTimeout = 3 * time.Minute

var (
	privateUnlockMu sync.Mutex
	privateUnlocks  = map[string]time.Time{} // login session ID → unlock expiry
)

func indexPathParts(indexPath utils.IndexPath) []string {
	return settings.PrivatePathParts(strings.Join(indexPath.Parts, "/"))
}

// InPrivateSpace reports whether indexPath is a private folder of the source or
// lies inside one.
func InPrivateSpace(sourcePath string, indexPath utils.IndexPath) bool {
	return settings.InPrivatePath(sourcePath, indexPathParts(indexPath))
}

// HasPrivateSpace reports whether any source configures a private folder.
func HasPrivateSpace() bool {
	for _, source := range settings.Config.Server.Sources {
		if source != nil && len(settings.PrivatePathsFor(source.Path)) > 0 {
			return true
		}
	}
	return false
}

// PrivateSpacePaths returns the configured private folders by source name, as
// slash-separated paths from the source root.
func PrivateSpacePaths() map[string][]string {
	result := map[string][]string{}
	for _, source := range settings.Config.Server.Sources {
		if source == nil {
			continue
		}
		for _, parts := range settings.PrivatePathsFor(source.Path) {
			result[source.Name] = append(result[source.Name], "/"+strings.Join(parts, "/"))
		}
	}
	return result
}

// PrivateSpaceUnlockedUntil returns when the unlock of a login session ends
// unless kept open, or the zero time when the private space is locked for it.
func PrivateSpaceUnlockedUntil(sessionID string) time.Time {
	if sessionID == "" {
		return time.Time{}
	}
	privateUnlockMu.Lock()
	defer privateUnlockMu.Unlock()
	expiry, ok := privateUnlocks[sessionID]
	if !ok {
		return time.Time{}
	}
	if !time.Now().Before(expiry) {
		delete(privateUnlocks, sessionID)
		return time.Time{}
	}
	return expiry
}

// PrivateSpaceOpenForToken reports whether the login session that tokenString
// belongs to has the private space open.
func PrivateSpaceOpenForToken(tokenString string) bool {
	privateUnlockMu.Lock()
	none := len(privateUnlocks) == 0
	privateUnlockMu.Unlock()
	if none {
		return false // the usual case; skip the session lookup
	}
	return !PrivateSpaceUnlockedUntil(LoginSessionIDForToken(tokenString)).IsZero()
}

// UnlockPrivateSpace opens the private space for one login session and returns
// when it locks unless kept open. Callers must have verified the user first.
func UnlockPrivateSpace(sessionID string) time.Time {
	if sessionID == "" {
		return time.Time{}
	}
	expiry := time.Now().Add(privateIdleTimeout)
	privateUnlockMu.Lock()
	privateUnlocks[sessionID] = expiry
	privateUnlockMu.Unlock()
	return expiry
}

// KeepPrivateSpaceOpen extends an unlock that is still in effect and reports
// whether it was. It never opens a locked space.
func KeepPrivateSpaceOpen(sessionID string) bool {
	now := time.Now()
	privateUnlockMu.Lock()
	defer privateUnlockMu.Unlock()
	expiry, ok := privateUnlocks[sessionID]
	if !ok {
		return false
	}
	if !now.Before(expiry) {
		delete(privateUnlocks, sessionID)
		return false
	}
	privateUnlocks[sessionID] = now.Add(privateIdleTimeout)
	return true
}

// LockPrivateSpace closes the private space for a login session at once.
func LockPrivateSpace(sessionID string) {
	privateUnlockMu.Lock()
	delete(privateUnlocks, sessionID)
	privateUnlockMu.Unlock()
}

func privateSpaceOpenFor(user *users.User) bool {
	return user != nil && user.PrivateSpaceOpen
}

// PrivateRealPathLocked reports whether realPath lies in a private space that
// the request of user has not opened. It is what stops a symlink elsewhere in
// the source from leading into a locked private space.
func PrivateRealPathLocked(realPath string, user *users.User) bool {
	return settings.RealPathInPrivatePath(realPath) && !privateSpaceOpenFor(user)
}

// AccessPermittedFor is AccessPermitted for a request's own user: it also lets
// the request into a private space that its login session has open.
func AccessPermittedFor(sourcePath string, indexPath utils.IndexPath, user *users.User) bool {
	if user == nil {
		return false
	}
	if InPrivateSpace(sourcePath, indexPath) && !privateSpaceOpenFor(user) {
		return false
	}
	if accessDb == nil {
		return true
	}
	return accessDb.Permitted(sourcePath, indexPath, user.Username)
}

// AccessPermittedAtRealPathFor is AccessPermittedAtRealPath for a request's own user.
func AccessPermittedAtRealPathFor(idx *indexing.Index, user *users.User, realPath string, isDir bool) bool {
	if user == nil {
		return false
	}
	if settings.RealPathInPrivatePath(realPath) && !privateSpaceOpenFor(user) {
		return false
	}
	if accessDb == nil {
		return true
	}
	return accessDb.PermittedAtRealPath(idx, user.Username, realPath, isDir)
}

// CheckChildItemAccessFor is CheckChildItemAccess for a request's own user: a
// private folder stays in the listing when the request's session has it open.
func CheckChildItemAccessFor(response *iteminfo.FileInfo, idx *indexing.Index, user *users.User) error {
	if user == nil {
		return CheckChildItemAccess(response, idx, "")
	}
	if accessDb != nil {
		if err := accessDb.CheckChildItemAccess(response, idx, user.Username); err != nil {
			return err
		}
	}
	if !privateSpaceOpenFor(user) {
		hidePrivateChildren(response, idx)
	}
	return nil
}

// hidePrivateChildren removes private folders from a directory listing.
func hidePrivateChildren(response *iteminfo.FileInfo, idx *indexing.Index) {
	if response == nil || idx == nil || len(settings.PrivatePathsFor(idx.Path)) == 0 {
		return
	}
	parentPath := idx.MakeIndexPath(response.Path, true)
	folders := response.Folders[:0:0]
	for _, folder := range response.Folders {
		if !InPrivateSpace(idx.Path, parentPath.Join(folder.Name, true)) {
			folders = append(folders, folder)
		}
	}
	response.Folders = folders
	files := response.Files[:0:0]
	for _, file := range response.Files {
		if !InPrivateSpace(idx.Path, parentPath.Join(file.Name, false)) {
			files = append(files, file)
		}
	}
	response.Files = files
}
