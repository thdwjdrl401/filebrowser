package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gtsteffaniak/filebrowser/backend/internal/database/users"
	"github.com/gtsteffaniak/filebrowser/backend/pkg/settings"
)

func TestDeriveRPIDTrustProxyHeaders(t *testing.T) {
	orig := settings.Config.Http.TrustProxyHeaders
	t.Cleanup(func() { settings.Config.Http.TrustProxyHeaders = orig })

	t.Run("trusted forwarded host", func(t *testing.T) {
		settings.Config.Http.TrustProxyHeaders = true
		req := httptest.NewRequest("GET", "http://127.0.0.1:8080/", nil)
		req.Host = "127.0.0.1:8080"
		req.Header.Set("X-Forwarded-Host", "files.example.com")

		if got := deriveRPID(req); got != "files.example.com" {
			t.Fatalf("deriveRPID() = %q, want files.example.com", got)
		}
	})

	t.Run("ignores untrusted forwarded host", func(t *testing.T) {
		settings.Config.Http.TrustProxyHeaders = false
		req := httptest.NewRequest("GET", "http://127.0.0.1:8080/", nil)
		req.Host = "127.0.0.1:8080"
		req.Header.Set("X-Forwarded-Host", "evil.example.com")

		if got := deriveRPID(req); got != "127.0.0.1" {
			t.Fatalf("deriveRPID() = %q, want 127.0.0.1", got)
		}
	})
}

func TestWebAuthnRequestOriginTrustProxyHeaders(t *testing.T) {
	orig := settings.Config.Http.TrustProxyHeaders
	t.Cleanup(func() { settings.Config.Http.TrustProxyHeaders = orig })

	t.Run("trusted forwarded host and proto", func(t *testing.T) {
		settings.Config.Http.TrustProxyHeaders = true
		req := httptest.NewRequest("GET", "http://127.0.0.1:8080/", nil)
		req.Host = "127.0.0.1:8080"
		req.Header.Set("X-Forwarded-Host", "files.example.com")
		req.Header.Set("X-Forwarded-Proto", "https")

		if got := webAuthnRequestOrigin(req); got != "https://files.example.com" {
			t.Fatalf("webAuthnRequestOrigin() = %q, want https://files.example.com", got)
		}
	})

	t.Run("ignores untrusted forwarded headers", func(t *testing.T) {
		settings.Config.Http.TrustProxyHeaders = false
		req := httptest.NewRequest("GET", "http://127.0.0.1:8080/", nil)
		req.Host = "127.0.0.1:8080"
		req.Header.Set("X-Forwarded-Host", "evil.example.com")
		req.Header.Set("X-Forwarded-Proto", "https")

		if got := webAuthnRequestOrigin(req); got != "http://127.0.0.1:8080" {
			t.Fatalf("webAuthnRequestOrigin() = %q, want http://127.0.0.1:8080", got)
		}
	})
}

func TestCheckPasswordlessUser(t *testing.T) {
	orig := settings.Config.Auth.Methods.OidcAuth
	t.Cleanup(func() { settings.Config.Auth.Methods.OidcAuth = orig })
	settings.Config.Auth.Methods.OidcAuth.Enabled = true
	settings.Config.Auth.Methods.OidcAuth.AllowedUsers = []string{"owner@example.com"}

	user := func(method users.LoginMethod, name string) *users.User {
		u := &users.User{}
		u.LoginMethod = method
		u.Username = name
		return u
	}
	mustChange := user(users.LoginMethodPassword, "admin")
	mustChange.RequirePasswordChange = true

	cases := []struct {
		name    string
		user    *users.User
		allowed bool
	}{
		{"password user", user(users.LoginMethodPassword, "admin"), true},
		{"password user who must change password", mustChange, false},
		{"listed oidc user", user(users.LoginMethodOidc, "Owner@example.com"), true},
		{"oidc user removed from allowedUsers", user(users.LoginMethodOidc, "former@example.com"), false},
		{"ldap user", user(users.LoginMethodLdap, "ldapuser"), false},
		{"proxy user", user(users.LoginMethodProxy, "proxyuser"), false},
	}
	for _, c := range cases {
		status, err := checkPasswordlessUser(c.user)
		if c.allowed && (status != 0 || err != nil) {
			t.Errorf("%s: status = %d err = %v, want allowed", c.name, status, err)
		}
		if !c.allowed && (status != http.StatusForbidden || err == nil) {
			t.Errorf("%s: status = %d err = %v, want 403", c.name, status, err)
		}
	}

	settings.Config.Auth.Methods.OidcAuth.Enabled = false
	if _, err := checkPasswordlessUser(user(users.LoginMethodOidc, "owner@example.com")); err == nil {
		t.Error("oidc user must be rejected when OIDC is disabled")
	}
}

func TestPasskeyRequiredAfterPassword(t *testing.T) {
	orig := settings.Config.Auth.Methods.PasskeyAuth
	t.Cleanup(func() { settings.Config.Auth.Methods.PasskeyAuth = orig })

	withPasskey := &users.User{}
	withPasskey.PasskeyCredentials = []users.WebAuthnCredential{{ID: "a"}}
	withBoth := &users.User{}
	withBoth.PasskeyCredentials = []users.WebAuthnCredential{{ID: "a"}}
	withBoth.TOTPSecret = "secret"

	settings.Config.Auth.Methods.PasskeyAuth.Passwordless = false
	if !passkeyRequiredAfterPassword(withPasskey) {
		t.Error("without passwordless, a passkey user must be asked for the passkey")
	}
	if passkeyRequiredAfterPassword(withBoth) || passkeyRequiredAfterPassword(&users.User{}) {
		t.Error("users with TOTP or without a passkey must not be asked for a passkey")
	}

	settings.Config.Auth.Methods.PasskeyAuth.Passwordless = true
	if passkeyRequiredAfterPassword(withPasskey) {
		t.Error("with passwordless, the password alone must be enough")
	}
}

func TestPrepForFrontend_ListsPasskeysWithoutKeys(t *testing.T) {
	stored := []users.WebAuthnCredential{{ID: "cred-1", Name: "MacBook", PublicKey: "key", AttestationObj: "obj", SignCount: 3}}
	u := users.User{}
	u.Username = "owner"
	u.PasskeyCredentials = stored

	out := PrepForFrontend(u)

	body, err := json.Marshal(out.FrontendUser)
	if err != nil {
		t.Fatal(err)
	}
	var rendered struct {
		PasskeyCredentials []map[string]any `json:"passkeyCredentials"`
	}
	if err = json.Unmarshal(body, &rendered); err != nil {
		t.Fatal(err)
	}
	if len(rendered.PasskeyCredentials) != 1 || rendered.PasskeyCredentials[0]["name"] != "MacBook" || rendered.PasskeyCredentials[0]["id"] != "cred-1" {
		t.Fatalf("rendered passkeys = %v, want the MacBook entry", rendered.PasskeyCredentials)
	}
	for _, secretField := range []string{"publicKey", "attestationObject", "signCount"} {
		if v, ok := rendered.PasskeyCredentials[0][secretField]; ok && v != "" && v != float64(0) {
			t.Errorf("rendered passkey exposes %s = %v", secretField, v)
		}
	}
	if stored[0].PublicKey != "key" || stored[0].SignCount != 3 {
		t.Errorf("PrepForFrontend changed the stored credential: %+v", stored[0])
	}
}

func TestPrivatePasswordAttempts(t *testing.T) {
	const userID = uint64(424242)
	t.Cleanup(func() { clearPrivatePasswordAttempts(userID) })

	for i := 1; i <= privatePasswordMaxFailures; i++ {
		if !beginPrivatePasswordAttempt(userID) {
			t.Fatalf("attempt %d must be allowed", i)
		}
	}
	if beginPrivatePasswordAttempt(userID) {
		t.Fatal("the attempt after the limit must be refused")
	}
	if !beginPrivatePasswordAttempt(userID + 1) {
		t.Error("another user must not be affected")
	}
	clearPrivatePasswordAttempts(userID + 1)

	// A correct password in time resets the count.
	clearPrivatePasswordAttempts(userID)
	for i := 1; i < privatePasswordMaxFailures; i++ {
		beginPrivatePasswordAttempt(userID)
	}
	clearPrivatePasswordAttempts(userID)
	if !beginPrivatePasswordAttempt(userID) {
		t.Error("the count must start over after a correct password")
	}
}

func TestPrivatePasswordAllowed(t *testing.T) {
	password := &users.User{}
	password.LoginMethod = users.LoginMethodPassword
	oidc := &users.User{}
	oidc.LoginMethod = users.LoginMethodOidc
	if !privatePasswordAllowed(password) {
		t.Error("a password account without a passkey may use its password")
	}
	if privatePasswordAllowed(oidc) {
		t.Error("an account without a password must not be offered the password route")
	}
}
