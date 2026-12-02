package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/gtsteffaniak/filebrowser/backend/internal/auth"
	"github.com/gtsteffaniak/filebrowser/backend/internal/database/users"
	"github.com/gtsteffaniak/filebrowser/backend/internal/errors"
	"github.com/gtsteffaniak/filebrowser/backend/internal/state"
	"github.com/gtsteffaniak/filebrowser/backend/internal/utils"
	"github.com/gtsteffaniak/go-logger/logger"
)

// privateSpaceStatus is what the client needs to draw the lock and pick the
// unlock prompt.
type privateSpaceStatus struct {
	Configured  bool                `json:"configured"`  // whether any private folder exists
	Paths       map[string][]string `json:"paths"`       // private folders by source name; only sent while unlocked
	Unlocked    bool                `json:"unlocked"`    // whether the user's private space is open now
	ExpiresAt   int64               `json:"expiresAt"`   // unix time the unlock ends unless kept alive; 0 when locked
	CanPasskey  bool                `json:"canPasskey"`  // the user can unlock with a passkey
	CanPassword bool                `json:"canPassword"` // the user can unlock with their password
}

// privateSpaceSessionID returns the login session of the request, creating its
// record when the session predates the device list. The unlock is tied to it.
func privateSpaceSessionID(r *http.Request, d *Context) string {
	if id := state.LoginSessionIDForToken(d.Token); id != "" {
		return id
	}
	recordLoginSession(r, d.User, d.Token, "")
	return state.LoginSessionIDForToken(d.Token)
}

// Wrong passwords at the private space are counted per user. After
// privatePasswordMaxFailures in a row the password route is closed for
// privatePasswordLockout; a passkey still works.
const (
	privatePasswordMaxFailures = 5
	privatePasswordLockout     = 15 * time.Minute
)

type privatePasswordFailures struct {
	count       int
	lockedUntil time.Time
}

var (
	privatePasswordMu    sync.Mutex
	privatePasswordFails = map[uint64]*privatePasswordFailures{}
)

// beginPrivatePasswordAttempt counts an attempt before the password is checked,
// so concurrent requests cannot all slip in under the limit. It reports false
// when the route is closed for the user.
func beginPrivatePasswordAttempt(userID uint64) bool {
	privatePasswordMu.Lock()
	defer privatePasswordMu.Unlock()
	now := time.Now()
	entry := privatePasswordFails[userID]
	if entry == nil {
		entry = &privatePasswordFailures{}
		privatePasswordFails[userID] = entry
	}
	if !entry.lockedUntil.IsZero() {
		if now.Before(entry.lockedUntil) {
			return false
		}
		*entry = privatePasswordFailures{}
	}
	entry.count++
	if entry.count >= privatePasswordMaxFailures {
		entry.lockedUntil = now.Add(privatePasswordLockout)
	}
	return true
}

// clearPrivatePasswordAttempts forgets the count after a correct password.
func clearPrivatePasswordAttempts(userID uint64) {
	privatePasswordMu.Lock()
	delete(privatePasswordFails, userID)
	privatePasswordMu.Unlock()
}

// privatePasswordAllowed reports whether the account may open the private space
// with its password. An account with a passkey must use the passkey.
func privatePasswordAllowed(user *users.User) bool {
	return user.LoginMethod == users.LoginMethodPassword && !(auth.IsWebAuthnEnabled() && user.HasPasskeyMFA())
}

func privateSpaceStatusFor(sessionID string, user *users.User) privateSpaceStatus {
	status := privateSpaceStatus{
		Configured:  state.HasPrivateSpace(),
		Paths:       map[string][]string{},
		CanPasskey:  auth.IsWebAuthnEnabled() && user.HasPasskeyMFA(),
		CanPassword: privatePasswordAllowed(user),
	}
	if until := state.PrivateSpaceUnlockedUntil(sessionID); !until.IsZero() {
		status.Unlocked = true
		status.ExpiresAt = until.Unix()
		status.Paths = state.PrivateSpacePaths()
	}
	return status
}

// @Summary Private space status
// @Description Returns the private folders and whether the current user has them unlocked.
// @Tags Auth
// @Produce json
// @Success 200 {object} privateSpaceStatus
// @Router /api/auth/private [get]
func privateSpaceStatusHandler(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	return RenderJSON(w, r, privateSpaceStatusFor(state.LoginSessionIDForToken(d.Token), d.User))
}

// @Summary Begin unlocking the private space with a passkey
// @Tags Auth
// @Produce json
// @Success 200 {object} map[string]interface{} "Passkey assertion options"
// @Failure 403 {object} map[string]string "Forbidden"
// @Router /api/auth/private/begin [post]
func privateSpaceBeginHandler(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	if err := requireSessionToken(d); err != nil {
		return http.StatusForbidden, err
	}
	if !auth.IsWebAuthnEnabled() {
		return http.StatusForbidden, errors.ErrPasskeyNotEnabled
	}
	registerRequestOrigin(r)

	sessionID, assertion, err := auth.GetWebAuthn().BeginVerification(d.User, passkeyRPID(r))
	if err != nil {
		return http.StatusForbidden, err
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	return http.StatusOK, json.NewEncoder(w).Encode(map[string]interface{}{
		"sessionID": sessionID,
		"publicKey": assertion.Response,
	})
}

// @Summary Finish unlocking the private space with a passkey
// @Tags Auth
// @Accept json
// @Produce json
// @Param session_id query string true "Session ID from begin"
// @Success 200 {object} privateSpaceStatus
// @Failure 403 {object} map[string]string "Forbidden"
// @Router /api/auth/private/finish [post]
func privateSpaceFinishHandler(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	if err := requireSessionToken(d); err != nil {
		return http.StatusForbidden, err
	}
	if !auth.IsWebAuthnEnabled() {
		return http.StatusForbidden, errors.ErrPasskeyNotEnabled
	}
	registerRequestOrigin(r)

	sessionID := r.URL.Query().Get("session_id")
	if sessionID == "" {
		return http.StatusBadRequest, errors.ErrPasskeyInvalidSession
	}
	if err := auth.GetWebAuthn().FinishVerification(d.User, sessionID, r); err != nil {
		return http.StatusForbidden, err
	}
	// The verification already succeeded; a failed counter update must not undo it.
	if err := state.UpdateUser(d.User, "", "PasskeyCredentials"); err != nil {
		logger.Errorf("failed to save passkey use for user %s: %v", d.User.Username, err)
	}

	loginSessionID := privateSpaceSessionID(r, d)
	if loginSessionID == "" {
		return http.StatusForbidden, fmt.Errorf("this login session cannot open the private space; sign in again")
	}
	state.UnlockPrivateSpace(loginSessionID)
	return RenderJSON(w, r, privateSpaceStatusFor(loginSessionID, d.User))
}

// @Summary Unlock the private space with the account password
// @Description For password accounts. The password is sent URL-encoded in X-Password.
// @Tags Auth
// @Produce json
// @Param X-Password header string true "URL-encoded password"
// @Success 200 {object} privateSpaceStatus
// @Failure 403 {object} map[string]string "Forbidden"
// @Router /api/auth/private/password [post]
func privateSpacePasswordHandler(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	if err := requireSessionToken(d); err != nil {
		return http.StatusForbidden, err
	}
	if !privatePasswordAllowed(d.User) {
		return http.StatusForbidden, fmt.Errorf("unlock this account with a passkey")
	}
	password, err := url.QueryUnescape(r.Header.Get("X-Password"))
	if err != nil || password == "" {
		return http.StatusBadRequest, fmt.Errorf("password is required")
	}
	// Read the stored hash fresh: d.User may be a copy with the password blanked.
	passwordHash := utils.InvalidPasswordHash
	if stored, getErr := state.GetUserByUsername(d.User.Username); getErr == nil && stored.ID == d.User.ID {
		passwordHash = stored.Password
	}
	if !beginPrivatePasswordAttempt(d.User.ID) {
		return http.StatusForbidden, fmt.Errorf("too many wrong passwords; try again later")
	}
	if err = utils.CheckPwd(password, passwordHash); err != nil {
		return http.StatusForbidden, errors.ErrUnauthorized
	}
	clearPrivatePasswordAttempts(d.User.ID)

	sessionID := privateSpaceSessionID(r, d)
	if sessionID == "" {
		return http.StatusForbidden, fmt.Errorf("this login session cannot open the private space; sign in again")
	}
	state.UnlockPrivateSpace(sessionID)
	return RenderJSON(w, r, privateSpaceStatusFor(sessionID, d.User))
}

// @Summary Keep the private space open
// @Description Extends an unlock that is still in effect. It does not open a locked space.
// @Tags Auth
// @Produce json
// @Success 200 {object} privateSpaceStatus
// @Router /api/auth/private/keepalive [post]
func privateSpaceKeepAliveHandler(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	if err := requireSessionToken(d); err != nil {
		return http.StatusForbidden, err
	}
	sessionID := state.LoginSessionIDForToken(d.Token)
	state.KeepPrivateSpaceOpen(sessionID)
	return RenderJSON(w, r, privateSpaceStatusFor(sessionID, d.User))
}

// @Summary Lock the private space
// @Tags Auth
// @Produce json
// @Success 200 {object} privateSpaceStatus
// @Router /api/auth/private/lock [post]
func privateSpaceLockHandler(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	sessionID := state.LoginSessionIDForToken(d.Token)
	state.LockPrivateSpace(sessionID)
	return RenderJSON(w, r, privateSpaceStatusFor(sessionID, d.User))
}
