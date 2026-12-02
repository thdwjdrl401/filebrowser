package auth

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/gtsteffaniak/filebrowser/backend/internal/database/users"
	fberrors "github.com/gtsteffaniak/filebrowser/backend/internal/errors"
	"github.com/gtsteffaniak/filebrowser/backend/pkg/settings"
)

const (
	testRPID   = "files.example.com"
	testOrigin = "https://files.example.com"
)

type passkeyTestUsers map[uint64]users.User

func (m passkeyTestUsers) GetUserByID(id uint64) (users.User, error) {
	u, ok := m[id]
	if !ok {
		return users.User{}, fberrors.ErrNotExist
	}
	return u, nil
}

func (m passkeyTestUsers) GetUserByUsername(username string) (users.User, error) {
	for _, u := range m {
		if u.Username == username {
			return u, nil
		}
	}
	return users.User{}, fberrors.ErrNotExist
}

// softPasskey signs assertions the way an authenticator holding one discoverable credential would.
type softPasskey struct {
	key    *ecdsa.PrivateKey
	credID []byte
}

func newSoftPasskey(t *testing.T) *softPasskey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	credID := make([]byte, 16)
	if _, err = rand.Read(credID); err != nil {
		t.Fatal(err)
	}
	return &softPasskey{key: key, credID: credID}
}

func (p *softPasskey) stored(t *testing.T) users.WebAuthnCredential {
	t.Helper()
	cose, err := webauthncbor.Marshal(webauthncose.EC2PublicKeyData{
		PublicKeyData: webauthncose.PublicKeyData{
			KeyType:   int64(webauthncose.EllipticKey),
			Algorithm: int64(webauthncose.AlgES256),
		},
		Curve:  int64(webauthncose.P256),
		XCoord: p.key.X.FillBytes(make([]byte, 32)),
		YCoord: p.key.Y.FillBytes(make([]byte, 32)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return users.WebAuthnCredential{
		ID:        base64.RawURLEncoding.EncodeToString(p.credID),
		PublicKey: base64.RawURLEncoding.EncodeToString(cose),
		Name:      "test",
	}
}

// assertionRequest builds the finish-login request body for the given challenge.
func (p *softPasskey) assertionRequest(t *testing.T, challenge string, userHandle string, userVerified bool) *http.Request {
	t.Helper()
	clientData, err := json.Marshal(map[string]string{
		"type":      "webauthn.get",
		"challenge": challenge,
		"origin":    testOrigin,
	})
	if err != nil {
		t.Fatal(err)
	}
	rpHash := sha256.Sum256([]byte(testRPID))
	flags := byte(0x01) // user present
	if userVerified {
		flags |= 0x04
	}
	authData := append(append([]byte{}, rpHash[:]...), flags, 0, 0, 0, 1)
	clientHash := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(append([]byte{}, authData...), clientHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, p.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}

	b64 := base64.RawURLEncoding.EncodeToString
	body, err := json.Marshal(map[string]any{
		"id":    b64(p.credID),
		"rawId": b64(p.credID),
		"type":  "public-key",
		"response": map[string]string{
			"clientDataJSON":    b64(clientData),
			"authenticatorData": b64(authData),
			"signature":         b64(sig),
			"userHandle":        b64([]byte(userHandle)),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/auth/webauthn/finish-passwordless", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	return req
}

func newPasswordlessTestService(t *testing.T, store passkeyTestUsers) *WebAuthnService {
	t.Helper()
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          testRPID,
		RPDisplayName: "test",
		RPOrigins:     []string{testOrigin},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &WebAuthnService{wa: wa, users: store, stopCh: make(chan struct{})}
}

func TestPasswordlessLogin(t *testing.T) {
	passkey := newSoftPasskey(t)
	owner := users.User{}
	owner.ID = 7
	owner.Username = "owner"
	owner.PasskeyCredentials = []users.WebAuthnCredential{passkey.stored(t)}
	other := users.User{}
	other.ID = 8
	other.Username = "other"
	store := passkeyTestUsers{7: owner, 8: other}

	begin := func(t *testing.T, svc *WebAuthnService) (string, string) {
		t.Helper()
		sessionID, assertion, err := svc.BeginPasswordlessLogin(testRPID)
		if err != nil {
			t.Fatalf("BeginPasswordlessLogin: %v", err)
		}
		return sessionID, assertion.Response.Challenge.String()
	}

	t.Run("challenge names no user and requires verification", func(t *testing.T) {
		svc := newPasswordlessTestService(t, store)
		_, assertion, err := svc.BeginPasswordlessLogin(testRPID)
		if err != nil {
			t.Fatal(err)
		}
		if len(assertion.Response.AllowedCredentials) != 0 {
			t.Errorf("allowCredentials = %v, want empty", assertion.Response.AllowedCredentials)
		}
		if assertion.Response.UserVerification != protocol.VerificationRequired {
			t.Errorf("userVerification = %q, want required", assertion.Response.UserVerification)
		}
	})

	t.Run("signs in the user named by the passkey", func(t *testing.T) {
		svc := newPasswordlessTestService(t, store)
		sessionID, challenge := begin(t, svc)
		user, err := svc.FinishPasswordlessLogin(sessionID, passkey.assertionRequest(t, challenge, "7", true))
		if err != nil {
			t.Fatalf("FinishPasswordlessLogin: %v", err)
		}
		if user.ID != 7 {
			t.Fatalf("user ID = %d, want 7", user.ID)
		}
		if user.PasskeyCredentials[0].SignCount != 1 {
			t.Errorf("sign count = %d, want 1", user.PasskeyCredentials[0].SignCount)
		}

		// A session is single use.
		_, err = svc.FinishPasswordlessLogin(sessionID, passkey.assertionRequest(t, challenge, "7", true))
		if !errors.Is(err, fberrors.ErrPasskeyInvalidSession) {
			t.Errorf("reused session: err = %v, want ErrPasskeyInvalidSession", err)
		}
	})

	t.Run("rejects an assertion without user verification", func(t *testing.T) {
		svc := newPasswordlessTestService(t, store)
		sessionID, challenge := begin(t, svc)
		_, err := svc.FinishPasswordlessLogin(sessionID, passkey.assertionRequest(t, challenge, "7", false))
		if !errors.Is(err, fberrors.ErrPasskeyVerification) {
			t.Errorf("err = %v, want ErrPasskeyVerification", err)
		}
	})

	t.Run("rejects a passkey presented for another user", func(t *testing.T) {
		svc := newPasswordlessTestService(t, store)
		sessionID, challenge := begin(t, svc)
		_, err := svc.FinishPasswordlessLogin(sessionID, passkey.assertionRequest(t, challenge, "8", true))
		if !errors.Is(err, fberrors.ErrPasskeyVerification) {
			t.Errorf("err = %v, want ErrPasskeyVerification", err)
		}
	})

	t.Run("rejects an unknown user handle", func(t *testing.T) {
		svc := newPasswordlessTestService(t, store)
		sessionID, challenge := begin(t, svc)
		for _, handle := range []string{"99", "owner", ""} {
			_, err := svc.FinishPasswordlessLogin(sessionID, passkey.assertionRequest(t, challenge, handle, true))
			if err == nil {
				t.Errorf("user handle %q: expected an error", handle)
			}
			sessionID, challenge = begin(t, svc)
		}
	})

	t.Run("rejects a signature from a different key", func(t *testing.T) {
		svc := newPasswordlessTestService(t, store)
		sessionID, challenge := begin(t, svc)
		forged := newSoftPasskey(t)
		forged.credID = passkey.credID
		_, err := svc.FinishPasswordlessLogin(sessionID, forged.assertionRequest(t, challenge, "7", true))
		if !errors.Is(err, fberrors.ErrPasskeyVerification) {
			t.Errorf("err = %v, want ErrPasskeyVerification", err)
		}
	})

	t.Run("rejects a challenge from another session", func(t *testing.T) {
		svc := newPasswordlessTestService(t, store)
		sessionID, _ := begin(t, svc)
		_, otherChallenge := begin(t, svc)
		_, err := svc.FinishPasswordlessLogin(sessionID, passkey.assertionRequest(t, otherChallenge, "7", true))
		if !errors.Is(err, fberrors.ErrPasskeyVerification) {
			t.Errorf("err = %v, want ErrPasskeyVerification", err)
		}
	})

	t.Run("session kinds are not interchangeable", func(t *testing.T) {
		svc := newPasswordlessTestService(t, store)
		sessionID, challenge := begin(t, svc)
		_, err := svc.FinishMFALogin(sessionID, passkey.assertionRequest(t, challenge, "7", true))
		if !errors.Is(err, fberrors.ErrPasskeyInvalidSession) {
			t.Errorf("FinishMFALogin with a passwordless session: err = %v, want ErrPasskeyInvalidSession", err)
		}

		assertion, sessionData, err := svc.wa.BeginLogin(&owner)
		if err != nil {
			t.Fatal(err)
		}
		svc.sessions.Store("mfa", &webAuthnSession{SessionData: sessionData, UserID: 7, ExpiresAt: time.Now().Add(time.Minute)})
		_, err = svc.FinishPasswordlessLogin("mfa", passkey.assertionRequest(t, assertion.Response.Challenge.String(), "7", true))
		if !errors.Is(err, fberrors.ErrPasskeyInvalidSession) {
			t.Errorf("FinishPasswordlessLogin with an MFA session: err = %v, want ErrPasskeyInvalidSession", err)
		}
	})
}

func TestDeriveWebAuthnConfig_PasswordlessRequiresResidentKey(t *testing.T) {
	origExternal := settings.Config.Http.ExternalUrl
	t.Cleanup(func() { settings.Config.Http.ExternalUrl = origExternal })
	settings.Config.Http.ExternalUrl = testOrigin

	cfg, err := deriveWebAuthnConfig(&settings.PasskeyAuthConfig{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AuthenticatorSelection.ResidentKey != "" {
		t.Errorf("default residentKey = %q, want unset", cfg.AuthenticatorSelection.ResidentKey)
	}

	cfg, err = deriveWebAuthnConfig(&settings.PasskeyAuthConfig{Enabled: true, Passwordless: true})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AuthenticatorSelection.ResidentKey != protocol.ResidentKeyRequirementRequired {
		t.Errorf("passwordless residentKey = %q, want required", cfg.AuthenticatorSelection.ResidentKey)
	}
}
