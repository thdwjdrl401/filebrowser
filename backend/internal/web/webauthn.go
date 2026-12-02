package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"

	"strings"

	"github.com/gtsteffaniak/filebrowser/backend/internal/activity"
	"github.com/gtsteffaniak/filebrowser/backend/internal/auth"
	activitydb "github.com/gtsteffaniak/filebrowser/backend/internal/database/activity"
	"github.com/gtsteffaniak/filebrowser/backend/internal/database/users"
	"github.com/gtsteffaniak/filebrowser/backend/internal/errors"
	"github.com/gtsteffaniak/filebrowser/backend/internal/state"
	"github.com/gtsteffaniak/filebrowser/backend/pkg/settings"
)

// @Summary Begin passkey MFA login
// @Description Verifies the user's password and returns a WebAuthn assertion challenge for passkey MFA.
// @Tags Auth
// @Accept json
// @Produce json
// @Param username query string true "Username"
// @Param X-Password header string true "URL-encoded password"
// @Success 200 {object} map[string]interface{} "Passkey assertion options"
// @Failure 403 {object} map[string]string "Forbidden"
// @Router /api/auth/webauthn/begin-login [post]
func beginPasskeyLoginHandler(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	if !auth.IsWebAuthnEnabled() {
		return http.StatusForbidden, errors.ErrPasskeyNotEnabled
	}

	registerRequestOrigin(r)

	username := r.URL.Query().Get("username")
	password := r.Header.Get("X-Password")
	password, err := url.QueryUnescape(password)
	if err != nil {
		return http.StatusBadRequest, err
	}

	rpID := passkeyRPID(r)
	svc := auth.GetWebAuthn()
	sessionID, assertion, err := svc.BeginMFALogin(username, password, rpID)
	if err != nil {
		if err == errors.ErrPasskeyNoCredential {
			return http.StatusForbidden, err
		}
		return http.StatusForbidden, err
	}

	response := map[string]interface{}{
		"sessionID": sessionID,
		"publicKey": assertion.Response,
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	return http.StatusOK, json.NewEncoder(w).Encode(response)
}

// @Summary Finish passkey MFA login
// @Description Verifies the WebAuthn assertion and returns a JWT token.
// @Tags Auth
// @Accept json
// @Produce json
// @Param session_id query string true "Passkey session ID from begin-login"
// @Success 200 {string} string "JWT token"
// @Failure 403 {object} map[string]string "Forbidden"
// @Router /api/auth/webauthn/finish-login [post]
func finishPasskeyLoginHandler(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	if !auth.IsWebAuthnEnabled() {
		return http.StatusForbidden, errors.ErrPasskeyNotEnabled
	}

	registerRequestOrigin(r)

	sessionID := r.URL.Query().Get("session_id")
	if sessionID == "" {
		return http.StatusBadRequest, errors.ErrPasskeyInvalidSession
	}

	svc := auth.GetWebAuthn()
	user, err := svc.FinishMFALogin(sessionID, r)
	if err != nil {
		return http.StatusForbidden, err
	}
	if err = state.UpdateUser(user, "", "PasskeyCredentials"); err != nil {
		return http.StatusInternalServerError, err
	}

	d.User = user
	status, err := printToken(w, r, d.User, "")
	if err != nil || status != 0 {
		return status, err
	}
	activity.RecordLogin(r, d.User)
	return 0, nil
}

// @Summary Begin passwordless passkey login
// @Description Returns a WebAuthn assertion challenge that any passkey registered for this site can answer. No username or password is sent.
// @Tags Auth
// @Produce json
// @Success 200 {object} map[string]interface{} "Passkey assertion options"
// @Failure 403 {object} map[string]string "Forbidden"
// @Router /api/auth/webauthn/begin-passwordless [post]
func beginPasswordlessLoginHandler(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	if !auth.IsPasswordlessPasskeyEnabled() {
		return http.StatusForbidden, errors.ErrPasskeyNotEnabled
	}

	registerRequestOrigin(r)

	svc := auth.GetWebAuthn()
	sessionID, assertion, err := svc.BeginPasswordlessLogin(passkeyRPID(r))
	if err != nil {
		return http.StatusInternalServerError, err
	}

	response := map[string]interface{}{
		"sessionID": sessionID,
		"publicKey": assertion.Response,
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	return http.StatusOK, json.NewEncoder(w).Encode(response)
}

// @Summary Finish passwordless passkey login
// @Description Verifies the WebAuthn assertion, resolves the user from the passkey and returns a JWT token.
// @Tags Auth
// @Accept json
// @Produce json
// @Param session_id query string true "Passkey session ID from begin-passwordless"
// @Success 200 {string} string "JWT token"
// @Failure 403 {object} map[string]string "Forbidden"
// @Router /api/auth/webauthn/finish-passwordless [post]
func finishPasswordlessLoginHandler(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	if !auth.IsPasswordlessPasskeyEnabled() {
		return http.StatusForbidden, errors.ErrPasskeyNotEnabled
	}

	registerRequestOrigin(r)

	sessionID := r.URL.Query().Get("session_id")
	if sessionID == "" {
		return http.StatusBadRequest, errors.ErrPasskeyInvalidSession
	}

	svc := auth.GetWebAuthn()
	user, err := svc.FinishPasswordlessLogin(sessionID, r)
	if err != nil {
		return http.StatusForbidden, err
	}
	if status, err := checkPasswordlessUser(user); err != nil {
		return status, err
	}
	if err = state.UpdateUser(user, "", "PasskeyCredentials"); err != nil {
		return http.StatusInternalServerError, err
	}

	d.User = user
	status, err := printToken(w, r, d.User, "")
	if err != nil || status != 0 {
		return status, err
	}
	activity.RecordLogin(r, d.User)
	return 0, nil
}

// passkeyRequiredAfterPassword reports whether a correct password must be followed
// by a passkey. With passwordless login a passkey is another way to sign in, not a
// second factor, so the password keeps working when the passkey device is lost.
func passkeyRequiredAfterPassword(user *users.User) bool {
	if settings.Config.Auth.Methods.PasskeyAuth.Passwordless {
		return false
	}
	return user.HasPasskeyMFA() && user.TOTPSecret == ""
}

// checkPasswordlessUser applies the account checks that the password and OIDC
// login paths apply, since a passkey login goes through neither. A verified
// passkey counts as two factors, so enforcedOtp is not applied here.
func checkPasswordlessUser(user *users.User) (int, error) {
	switch user.LoginMethod {
	case users.LoginMethodPassword:
		if user.RequirePasswordChange {
			return http.StatusForbidden, errors.ErrPasswordChangeRequired
		}
	case users.LoginMethodOidc:
		// Removing someone from allowedUsers must also stop their passkeys.
		oidcCfg := settings.Config.Auth.Methods.OidcAuth
		if !oidcCfg.Enabled || (len(oidcCfg.AllowedUsers) > 0 && !oidcUserListed(oidcCfg.AllowedUsers, user.Username)) {
			return http.StatusForbidden, errors.ErrUnauthorized
		}
	default:
		// LDAP, proxy and JWT accounts are enabled and disabled by their own
		// source, which a passkey login would not consult.
		return http.StatusForbidden, errors.ErrWrongLoginMethod
	}
	return 0, nil
}

// @Summary Begin passkey registration
// @Description Returns WebAuthn credential creation options for adding a new passkey.
// @Tags Auth
// @Accept json
// @Produce json
// @Success 200 {object} map[string]interface{} "Passkey creation options"
// @Failure 403 {object} map[string]string "Forbidden"
// @Router /api/auth/webauthn/begin-register [post]
func beginPasskeyRegistrationHandler(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	if !auth.IsWebAuthnEnabled() {
		return http.StatusForbidden, errors.ErrPasskeyNotEnabled
	}
	if d.User.LoginMethod == users.LoginMethodPassword && d.User.HasPasskeyMFA() {
		if err := checkOtpActorPassword(r, d, d.User.Username); err != nil {
			return http.StatusUnauthorized, err
		}
	}

	registerRequestOrigin(r)

	rpID := passkeyRPID(r)
	svc := auth.GetWebAuthn()
	sessionID, creation, err := svc.BeginRegistration(d.User, rpID)
	if err != nil {
		return http.StatusInternalServerError, err
	}

	response := map[string]interface{}{
		"sessionID": sessionID,
		"publicKey": creation.Response,
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	return http.StatusOK, json.NewEncoder(w).Encode(response)
}

// @Summary Finish passkey registration
// @Description Verifies the attestation and stores the new passkey credential.
// @Tags Auth
// @Accept json
// @Produce json
// @Param session_id query string true "Registration session ID"
// @Param name query string true "Display name for the passkey"
// @Success 200 {object} map[string]string "Success"
// @Failure 403 {object} map[string]string "Forbidden"
// @Router /api/auth/webauthn/finish-register [post]
func finishPasskeyRegistrationHandler(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	if !auth.IsWebAuthnEnabled() {
		return http.StatusForbidden, errors.ErrPasskeyNotEnabled
	}
	if d.User.LoginMethod == users.LoginMethodPassword && d.User.HasPasskeyMFA() {
		if err := checkOtpActorPassword(r, d, d.User.Username); err != nil {
			return http.StatusUnauthorized, err
		}
	}

	registerRequestOrigin(r)

	sessionID := r.URL.Query().Get("session_id")
	credentialName := r.URL.Query().Get("name")
	if sessionID == "" {
		return http.StatusBadRequest, errors.ErrPasskeyInvalidSession
	}
	if credentialName == "" {
		credentialName = "Passkey"
	}

	svc := auth.GetWebAuthn()
	if err := svc.FinishRegistration(d.User, sessionID, credentialName, r); err != nil {
		return http.StatusForbidden, err
	}

	if err := state.UpdateUser(d.User, "", "PasskeyCredentials"); err != nil {
		return http.StatusInternalServerError, err
	}

	activity.RecordAuth(r, d.User, activitydb.EventPasskeyRegister, activitydb.Details{
		PasskeyName: credentialName,
	})

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(map[string]string{"status": "ok"}); err != nil {
		return http.StatusInternalServerError, err
	}
	return http.StatusOK, nil
}

// @Summary Delete a passkey credential
// @Description Removes a passkey credential by its ID.
// @Tags Auth
// @Param id path string true "Base64-encoded credential ID"
// @Success 200 {object} map[string]string "Success"
// @Failure 403 {object} map[string]string "Forbidden"
// @Router /api/auth/webauthn/{id} [delete]
func deletePasskeyCredentialHandler(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	if !auth.IsWebAuthnEnabled() {
		return http.StatusForbidden, errors.ErrPasskeyNotEnabled
	}
	if d.User.LoginMethod == users.LoginMethodPassword {
		if err := checkOtpActorPassword(r, d, d.User.Username); err != nil {
			return http.StatusUnauthorized, err
		}
	}

	credentialID := r.PathValue("id")
	if credentialID == "" {
		return http.StatusBadRequest, nil
	}

	passkeyName := credentialID
	for _, cred := range d.User.PasskeyCredentials {
		if cred.ID == credentialID {
			passkeyName = cred.Name
			break
		}
	}

	svc := auth.GetWebAuthn()
	if err := svc.DeleteCredential(d.User, credentialID); err != nil {
		return http.StatusNotFound, err
	}

	if err := state.UpdateUser(d.User, "", "PasskeyCredentials"); err != nil {
		return http.StatusInternalServerError, err
	}

	activity.RecordAuth(r, d.User, activitydb.EventPasskeyDelete, activitydb.Details{
		PasskeyName: passkeyName,
	})

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(map[string]string{"status": "ok"}); err != nil {
		return http.StatusInternalServerError, err
	}
	return http.StatusOK, nil
}

func deriveRPID(r *http.Request) string {
	host := requestHost(r)
	if i := strings.LastIndex(host, ":"); i != -1 {
		host = host[:i]
	}
	return host
}

// passkeyRPID returns the RP ID to use for a ceremony. With passwordless login the
// passkey is the only factor, so the RP ID comes from the configuration
// (auth.methods.passkey.rpId or http.externalUrl) and not from request headers.
func passkeyRPID(r *http.Request) string {
	if auth.IsPasswordlessPasskeyEnabled() {
		return ""
	}
	return deriveRPID(r)
}

func webAuthnRequestOrigin(r *http.Request) string {
	return fmt.Sprintf("%s://%s", requestScheme(r), requestHost(r))
}

// registerRequestOrigin registers the request's origin and RP ID with the WebAuthn service.
func registerRequestOrigin(r *http.Request) {
	if auth.IsPasswordlessPasskeyEnabled() {
		// Only the configured origins are accepted; see passkeyRPID.
		return
	}
	origin := webAuthnRequestOrigin(r)
	rpID := deriveRPID(r)
	svc := auth.GetWebAuthn()
	if svc != nil {
		svc.EnsureOrigin(origin)
		svc.EnsureRPID(rpID)
	}
}
