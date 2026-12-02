package state

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
	fberrors "github.com/gtsteffaniak/filebrowser/backend/internal/errors"
	"github.com/gtsteffaniak/filebrowser/backend/pkg/settings"
)

func initLoginSessionTestState(t *testing.T) {
	t.Helper()
	t.Setenv("FILEBROWSER_ONLYOFFICE_SECRET", "")
	settings.Initialize("../../../_docker/src/noauth/backend/config.yaml")
	settings.Env.IsPlaywright = true
	if _, err := Initialize(filepath.Join(t.TempDir(), "filebrowser.sqlite")); err != nil {
		t.Fatal(err)
	}
	forgetLoadedLoginSessions()
	t.Cleanup(func() {
		forgetLoadedLoginSessions()
		_ = Close()
	})
}

// forgetLoadedLoginSessions makes the next call read the sessions from the database again.
func forgetLoadedLoginSessions() {
	loginSessionsMu.Lock()
	loginSessionsLoaded = false
	loginSessions = nil
	loginSessionsMu.Unlock()
}

// sessionTokenForTest returns a registered session token for userID.
func sessionTokenForTest(t *testing.T, userID uint64, label string) string {
	t.Helper()
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"jti": label,
		"exp": time.Now().Add(time.Hour).Unix(),
	}).SignedString([]byte("test-key"))
	if err != nil {
		t.Fatal(err)
	}
	if err = RegisterSessionToken(token, userID); err != nil {
		t.Fatal(err)
	}
	return token
}

func TestLoginSessions_RecordListRotate(t *testing.T) {
	initLoginSessionTestState(t)
	const owner, other = uint64(7), uint64(8)

	first := sessionTokenForTest(t, owner, "first")
	if err := RecordLoginSession(owner, first, "oidc", strings.Repeat("a", 500), "10.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if err := RecordLoginSession(owner, first, "oidc", "again", "10.0.0.1"); err != nil {
		t.Fatal(err)
	}

	list := ListLoginSessions(owner, first)
	if len(list) != 1 || !list[0].Current || list[0].Method != "oidc" || len(list[0].UserAgent) != loginSessionUserAgentMax {
		t.Fatalf("list = %+v, want one current oidc session with a truncated user agent", list)
	}
	body, _ := json.Marshal(list)
	if strings.Contains(strings.ToLower(string(body)), "hash") {
		t.Errorf("session view exposes token hashes: %s", body)
	}
	if got := ListLoginSessions(other, first); len(got) != 0 {
		t.Errorf("another user sees %d sessions, want 0", len(got))
	}

	second := sessionTokenForTest(t, owner, "second")
	RotateLoginSession(first, second)
	for _, token := range []string{first, second} {
		list = ListLoginSessions(owner, token)
		if len(list) != 1 || !list[0].Current {
			t.Errorf("after rotation the session must stay current for both tokens, got %+v", list)
		}
	}

	// The record survives a restart.
	forgetLoadedLoginSessions()
	if list = ListLoginSessions(owner, second); len(list) != 1 || !list[0].Current {
		t.Errorf("after reload list = %+v, want the same session", list)
	}

	if !TouchLoginSession(second, "10.0.0.2") {
		t.Error("TouchLoginSession must find the session")
	}
	if got := ListLoginSessions(owner, second)[0].IP; got != "10.0.0.2" {
		t.Errorf("IP after touch = %q, want 10.0.0.2", got)
	}
	if TouchLoginSession(sessionTokenForTest(t, owner, "untracked"), "") {
		t.Error("TouchLoginSession must report a token without a record")
	}
}

func TestLoginSessions_RevokeOne(t *testing.T) {
	initLoginSessionTestState(t)
	const owner, other = uint64(7), uint64(8)

	oldToken := sessionTokenForTest(t, owner, "old")
	newToken := sessionTokenForTest(t, owner, "new")
	if err := RecordLoginSession(owner, oldToken, "passkey", "ua", ""); err != nil {
		t.Fatal(err)
	}
	RotateLoginSession(oldToken, newToken)
	id := ListLoginSessions(owner, "")[0].ID

	if err := RevokeLoginSession(other, id); !errors.Is(err, fberrors.ErrNotExist) {
		t.Fatalf("another user revoking the session: err = %v, want ErrNotExist", err)
	}
	if IsTokenRevoked(newToken) {
		t.Fatal("a refused revoke must leave the token valid")
	}

	if err := RevokeLoginSession(owner, id); err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{oldToken, newToken} {
		if !IsTokenRevoked(token) {
			t.Error("both the current and the rotated-out token must be revoked")
		}
		if _, _, ok := HashedTokenOwner(token); ok {
			t.Error("a revoked token must lose its owner mapping")
		}
	}
	if got := ListLoginSessions(owner, ""); len(got) != 0 {
		t.Errorf("list after revoke = %+v, want empty", got)
	}
	if err := RevokeLoginSession(owner, id); !errors.Is(err, fberrors.ErrNotExist) {
		t.Errorf("revoking twice: err = %v, want ErrNotExist", err)
	}
}

func TestLoginSessions_RevokeOthers(t *testing.T) {
	initLoginSessionTestState(t)
	const owner, other = uint64(7), uint64(8)

	current := sessionTokenForTest(t, owner, "current")
	laptop := sessionTokenForTest(t, owner, "laptop")
	untracked := sessionTokenForTest(t, owner, "untracked")
	stranger := sessionTokenForTest(t, other, "stranger")
	for token, user := range map[string]uint64{current: owner, laptop: owner, stranger: other} {
		if err := RecordLoginSession(user, token, "password", "ua", ""); err != nil {
			t.Fatal(err)
		}
	}

	revoked, err := RevokeOtherLoginSessions(owner, current)
	if err != nil {
		t.Fatal(err)
	}
	if revoked != 2 {
		t.Errorf("revoked = %d, want 2 (the laptop and the session without a record)", revoked)
	}
	if IsTokenRevoked(current) || IsTokenRevoked(stranger) {
		t.Error("the current session and other users' sessions must stay valid")
	}
	if !IsTokenRevoked(laptop) || !IsTokenRevoked(untracked) {
		t.Error("every other session of the user must be revoked")
	}
	if list := ListLoginSessions(owner, current); len(list) != 1 || !list[0].Current {
		t.Errorf("list = %+v, want only the current session", list)
	}
	if list := ListLoginSessions(other, stranger); len(list) != 1 {
		t.Errorf("the other user's list = %+v, want one session", list)
	}
}

func TestLoginSessions_ConcurrentRenewTokensAreRevoked(t *testing.T) {
	initLoginSessionTestState(t)
	const owner = uint64(7)

	t1 := sessionTokenForTest(t, owner, "t1")
	t2 := sessionTokenForTest(t, owner, "t2")
	t3 := sessionTokenForTest(t, owner, "t3")
	if err := RecordLoginSession(owner, t1, "password", "ua", ""); err != nil {
		t.Fatal(err)
	}
	// Two renews carrying t1 each mint a replacement.
	RotateLoginSession(t1, t2)
	RotateLoginSession(t1, t3)

	list := ListLoginSessions(owner, t2)
	if len(list) != 1 || !list[0].Current {
		t.Fatalf("list = %+v, want one session that t2 belongs to", list)
	}
	if err := RevokeLoginSession(owner, list[0].ID); err != nil {
		t.Fatal(err)
	}
	for label, token := range map[string]string{"t1": t1, "t2": t2, "t3": t3} {
		if !IsTokenRevoked(token) {
			t.Errorf("%s is still valid after the device was signed out", label)
		}
	}
}

func TestLoginSessions_RecordRefusesDeadOrForeignTokens(t *testing.T) {
	initLoginSessionTestState(t)
	const owner, other = uint64(7), uint64(8)

	revoked := sessionTokenForTest(t, owner, "revoked")
	if err := RevokeToken(revoked); err != nil {
		t.Fatal(err)
	}
	foreign := sessionTokenForTest(t, other, "foreign")
	apiToken := "plain-api-token"
	if err := AddApiToken(apiToken, owner); err != nil {
		t.Fatal(err)
	}
	for label, token := range map[string]string{"revoked": revoked, "foreign": foreign, "api": apiToken, "unregistered": "never-seen"} {
		if err := RecordLoginSession(owner, token, "", "ua", ""); err != nil {
			t.Fatalf("%s: %v", label, err)
		}
	}
	if list := ListLoginSessions(owner, ""); len(list) != 0 {
		t.Errorf("list = %+v, want no sessions for revoked, foreign, API or unregistered tokens", list)
	}
}

func TestLoginSessions_Logout(t *testing.T) {
	initLoginSessionTestState(t)
	const owner = uint64(7)

	oldToken := sessionTokenForTest(t, owner, "old")
	newToken := sessionTokenForTest(t, owner, "new")
	if err := RecordLoginSession(owner, oldToken, "password", "ua", ""); err != nil {
		t.Fatal(err)
	}
	RotateLoginSession(oldToken, newToken)

	// logoutHandler revokes the presented token, then ends the session.
	if err := RevokeToken(newToken); err != nil {
		t.Fatal(err)
	}
	EndLoginSessionForToken(newToken)

	if !IsTokenRevoked(oldToken) {
		t.Error("logout must also revoke the rotated-out token of the session")
	}
	if got := ListLoginSessions(owner, ""); len(got) != 0 {
		t.Errorf("list after logout = %+v, want empty", got)
	}
}
