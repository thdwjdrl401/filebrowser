package web

import (
	libErrors "errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gtsteffaniak/filebrowser/backend/internal/auth"
	"github.com/gtsteffaniak/filebrowser/backend/internal/database/users"
	"github.com/gtsteffaniak/filebrowser/backend/internal/errors"
	"github.com/gtsteffaniak/filebrowser/backend/internal/state"
	"github.com/gtsteffaniak/filebrowser/backend/internal/utils"
	"github.com/gtsteffaniak/filebrowser/backend/pkg/settings"
	"github.com/gtsteffaniak/go-logger/logger"
)

// mintAndRegisterSessionToken creates a minimal session JWT and registers its hash for auth lookup.
func mintAndRegisterSessionToken(user *users.User) (string, error) {
	if user == nil || user.ID == 0 {
		return "", fmt.Errorf("invalid user for session token")
	}
	expires := time.Hour * time.Duration(settings.Config.Auth.TokenExpirationHours)
	name := "WEB_TOKEN_" + utils.InsecureRandomIdentifier(4)
	tokenString, _, err := auth.MakeSignedTokenAPI(user, name, expires, user.Permissions, true)
	if err != nil {
		return "", err
	}
	if err := state.RegisterSessionToken(tokenString, user.ID); err != nil {
		return "", err
	}
	return tokenString, nil
}

// replaceSessionToken mints and registers the replacement before retiring the
// prior token. If minting or registration fails the current session is left
// untouched. The prior token is retired with a grace window (not revoked
// immediately) so requests already in flight with the old cookie stay valid.
func replaceSessionToken(oldToken string, user *users.User) (string, error) {
	// A session signed out while this renew was in flight must not get a new token.
	if oldToken != "" {
		if _, isSession, ok := state.HashedTokenOwner(oldToken); !ok || !isSession || state.IsTokenRevoked(oldToken) {
			return "", errors.ErrUnauthorized
		}
	}
	newToken, err := mintAndRegisterSessionToken(user)
	if err != nil {
		return "", err
	}
	if oldToken == "" || oldToken == newToken {
		return newToken, nil
	}
	if err := state.RetireSessionToken(oldToken); err != nil {
		if cleanupErr := state.RemoveApiToken(newToken); cleanupErr != nil {
			logger.Errorf("failed to roll back replacement session token: %v", cleanupErr)
		}
		return "", err
	}
	state.RotateLoginSession(oldToken, newToken)
	return newToken, nil
}

// loginSessionMethod names how the request signed in, for the device list.
func loginSessionMethod(r *http.Request, user *users.User) string {
	switch {
	case strings.HasSuffix(r.URL.Path, "/auth/webauthn/finish-passwordless"):
		return "passkey"
	case strings.HasSuffix(r.URL.Path, "/auth/webauthn/finish-login"):
		return "password+passkey"
	}
	return string(user.LoginMethod)
}

// recordLoginSession adds the browser that just received tokenString to the
// user's device list. A failure here must not fail the login itself.
func recordLoginSession(r *http.Request, user *users.User, tokenString, method string) {
	if user == nil || tokenString == "" {
		return
	}
	if err := state.RecordLoginSession(user.ID, tokenString, method, r.UserAgent(), GetRemoteIP(r)); err != nil {
		logger.Errorf("failed to record login session for user %s: %v", user.Username, err)
	}
}

// requireSessionToken limits device management to browser sessions. A named API
// token, which may be restricted, must not list or sign out its owner's devices.
func requireSessionToken(d *Context) error {
	owner, isSession, ok := state.HashedTokenOwner(d.Token)
	if !ok || !isSession || d.User == nil || owner != d.User.ID {
		return fmt.Errorf("managing signed-in devices requires a browser session")
	}
	return nil
}

// @Summary List signed-in devices
// @Description Returns the current user's login sessions, the requesting one first.
// @Tags Auth
// @Produce json
// @Success 200 {array} state.LoginSessionView
// @Router /api/auth/sessions [get]
func listLoginSessionsHandler(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	if err := requireSessionToken(d); err != nil {
		return http.StatusForbidden, err
	}
	return RenderJSON(w, r, state.ListLoginSessions(d.User.ID, d.Token))
}

// @Summary Sign out one device
// @Description Revokes one of the current user's login sessions.
// @Tags Auth
// @Param id path string true "Session ID"
// @Success 204
// @Failure 404 {object} map[string]string "Not found"
// @Router /api/auth/sessions/{id} [delete]
func revokeLoginSessionHandler(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	if err := requireSessionToken(d); err != nil {
		return http.StatusForbidden, err
	}
	if err := state.RevokeLoginSession(d.User.ID, r.PathValue("id")); err != nil {
		if libErrors.Is(err, errors.ErrNotExist) {
			return http.StatusNotFound, err
		}
		return http.StatusInternalServerError, err
	}
	return http.StatusNoContent, nil
}

// @Summary Sign out all other devices
// @Description Revokes every login session of the current user except the requesting one.
// @Tags Auth
// @Produce json
// @Success 200 {object} map[string]int
// @Router /api/auth/sessions [delete]
func revokeOtherLoginSessionsHandler(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	if err := requireSessionToken(d); err != nil {
		return http.StatusForbidden, err
	}
	revoked, err := state.RevokeOtherLoginSessions(d.User.ID, d.Token)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	return RenderJSON(w, r, map[string]int{"revoked": revoked})
}
