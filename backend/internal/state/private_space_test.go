package state

import (
	"testing"
	"time"

	"github.com/gtsteffaniak/filebrowser/backend/internal/database/users"
	"github.com/gtsteffaniak/filebrowser/backend/internal/utils"
	"github.com/gtsteffaniak/filebrowser/backend/pkg/indexing"
	"github.com/gtsteffaniak/filebrowser/backend/pkg/indexing/iteminfo"
	"github.com/gtsteffaniak/filebrowser/backend/pkg/settings"
	"golang.org/x/text/unicode/norm"
)

const privateTestSource = "/srv/private-test"

func configurePrivateSpaceForTest(t *testing.T, paths ...string) {
	t.Helper()
	origMap := settings.Config.Server.SourceMap
	origSources := settings.Config.Server.Sources
	origDb := accessDb
	source := &settings.Source{Path: privateTestSource, Name: "private-test"}
	source.Config.PrivatePaths = paths
	settings.Config.Server.SourceMap = map[string]*settings.Source{privateTestSource: source}
	settings.Config.Server.Sources = []*settings.Source{source}
	accessDb = nil // without access rules everything that is not private is allowed
	t.Cleanup(func() {
		settings.Config.Server.SourceMap = origMap
		settings.Config.Server.Sources = origSources
		accessDb = origDb
		privateUnlockMu.Lock()
		privateUnlocks = map[string]time.Time{}
		privateUnlockMu.Unlock()
	})
}

func privateTestPath(path string, isDir bool) utils.IndexPath {
	return utils.IndexPathFromNormalized(path, isDir)
}

// requestUser is the per-request copy of a user, marked the way the middleware marks it.
func requestUser(name string, open bool) *users.User {
	u := &users.User{}
	u.Username = name
	u.PrivateSpaceOpen = open
	return u
}

func TestInPrivateSpace(t *testing.T) {
	configurePrivateSpaceForTest(t, "/vault", "docs/secret/", "/"+norm.NFC.String("프라이빗"), "", "/")

	inside := []string{"/vault", "/vault/", "/vault/a.txt", "/vault/deep/er/file", "/docs/secret", "/docs/secret/x", "/" + norm.NFD.String("프라이빗") + "/사진.jpg"}
	for _, path := range inside {
		if !InPrivateSpace(privateTestSource, privateTestPath(path, true)) {
			t.Errorf("InPrivateSpace(%q) = false, want true", path)
		}
	}
	outside := []string{"/", "/vault2", "/vaul", "/docs", "/docs/secrets", "/public/vault", "/Vault"}
	for _, path := range outside {
		if InPrivateSpace(privateTestSource, privateTestPath(path, true)) {
			t.Errorf("InPrivateSpace(%q) = true, want false", path)
		}
	}
	if InPrivateSpace("/srv/other", privateTestPath("/vault", true)) {
		t.Error("another source must not inherit the private paths")
	}
}

func TestPrivatePathRelations(t *testing.T) {
	configurePrivateSpaceForTest(t, "/docs/secret")

	cases := []struct {
		path                string
		in, holds, above    bool
	}{
		{"/", false, true, true},
		{"/docs", false, true, true},
		{"/docs/secret", true, true, false},
		{"/docs/secret/a", true, false, false},
		{"/docs/open", false, false, false},
		{"/other", false, false, false},
	}
	for _, c := range cases {
		parts := settings.PrivatePathParts(c.path)
		if got := settings.InPrivatePath(privateTestSource, parts); got != c.in {
			t.Errorf("InPrivatePath(%q) = %v, want %v", c.path, got, c.in)
		}
		if got := settings.HoldsPrivatePath(privateTestSource, parts); got != c.holds {
			t.Errorf("HoldsPrivatePath(%q) = %v, want %v", c.path, got, c.holds)
		}
		if got := settings.AbovePrivatePath(privateTestSource, parts); got != c.above {
			t.Errorf("AbovePrivatePath(%q) = %v, want %v", c.path, got, c.above)
		}
		real := privateTestSource + c.path
		if got := settings.RealPathInPrivatePath(real); got != c.in {
			t.Errorf("RealPathInPrivatePath(%q) = %v, want %v", real, got, c.in)
		}
		if got := settings.RealPathHoldsPrivatePath(real); got != c.holds {
			t.Errorf("RealPathHoldsPrivatePath(%q) = %v, want %v", real, got, c.holds)
		}
	}
	for _, real := range []string{"/srv/elsewhere/docs/secret", "/srv/private-test-2/docs/secret", "/srv"} {
		if settings.RealPathInPrivatePath(real) || settings.RealPathHoldsPrivatePath(real) {
			t.Errorf("%q is outside the source and must not relate to its private path", real)
		}
	}
}

func TestPrivateSpace_UsernameChecksAlwaysDeny(t *testing.T) {
	configurePrivateSpaceForTest(t, "/vault")
	secret := privateTestPath("/vault/a.txt", false)
	public := privateTestPath("/public/a.txt", false)
	idx := &indexing.Index{}
	idx.Path = privateTestSource

	UnlockPrivateSpace("session-of-owner")

	// A username is all that shares, API tokens and WebDAV have. It never opens
	// the private space, even while one of the owner's sessions has it open.
	if AccessPermitted(privateTestSource, secret, "owner") {
		t.Error("AccessPermitted by username must refuse a private path")
	}
	if AccessPermittedAtRealPath(idx, "owner", privateTestSource+"/vault/a.txt", false) {
		t.Error("AccessPermittedAtRealPath by username must refuse a private path")
	}
	if !AccessPermitted(privateTestSource, public, "owner") || !AccessPermittedAtRealPath(idx, "owner", privateTestSource+"/public/a.txt", false) {
		t.Error("paths outside the private space must stay open")
	}
}

func TestPrivateSpace_OpensOnlyForTheMarkedRequest(t *testing.T) {
	configurePrivateSpaceForTest(t, "/vault")
	secret := privateTestPath("/vault/a.txt", false)
	public := privateTestPath("/public/a.txt", false)
	idx := &indexing.Index{}
	idx.Path = privateTestSource
	realSecret := privateTestSource + "/vault/a.txt"

	unlocked := requestUser("owner", true)
	otherDevice := requestUser("owner", false)

	if !AccessPermittedFor(privateTestSource, secret, unlocked) || !AccessPermittedAtRealPathFor(idx, unlocked, realSecret, false) {
		t.Error("the request of the unlocked session must reach the private space")
	}
	if AccessPermittedFor(privateTestSource, secret, otherDevice) || AccessPermittedAtRealPathFor(idx, otherDevice, realSecret, false) {
		t.Error("another device of the same account must stay locked out")
	}
	if AccessPermittedFor(privateTestSource, secret, nil) || AccessPermittedAtRealPathFor(idx, nil, realSecret, false) {
		t.Error("a request without a user must be refused")
	}
	if !AccessPermittedFor(privateTestSource, public, otherDevice) {
		t.Error("paths outside the private space must stay open")
	}
}

func TestPrivateSpace_UnlockIsPerSession(t *testing.T) {
	configurePrivateSpaceForTest(t, "/vault")

	if !PrivateSpaceUnlockedUntil("a").IsZero() || !UnlockPrivateSpace("").IsZero() || !PrivateSpaceUnlockedUntil("").IsZero() {
		t.Fatal("nothing is unlocked at the start, and an empty session can never unlock")
	}
	UnlockPrivateSpace("a")
	if PrivateSpaceUnlockedUntil("a").IsZero() {
		t.Fatal("session a must be unlocked")
	}
	if !PrivateSpaceUnlockedUntil("b").IsZero() {
		t.Error("unlocking session a must not unlock session b")
	}

	LockPrivateSpace("a")
	if !PrivateSpaceUnlockedUntil("a").IsZero() {
		t.Error("locking must close the private space at once")
	}

	// An unlock that ran out is treated as locked, and a keep-alive cannot revive it.
	privateUnlockMu.Lock()
	privateUnlocks["a"] = time.Now().Add(-time.Second)
	privateUnlockMu.Unlock()
	if KeepPrivateSpaceOpen("a") || !PrivateSpaceUnlockedUntil("a").IsZero() {
		t.Error("an expired unlock must stay locked")
	}
	if KeepPrivateSpaceOpen("never-unlocked") || !PrivateSpaceUnlockedUntil("never-unlocked").IsZero() {
		t.Error("a keep-alive must not open a locked private space")
	}

	// A keep-alive pushes a nearly expired unlock back to the full idle window.
	privateUnlockMu.Lock()
	privateUnlocks["a"] = time.Now().Add(time.Second)
	privateUnlockMu.Unlock()
	if !KeepPrivateSpaceOpen("a") {
		t.Fatal("a keep-alive must extend an unlock that is still in effect")
	}
	if left := time.Until(PrivateSpaceUnlockedUntil("a")); left < privateIdleTimeout-time.Second {
		t.Errorf("after a keep-alive %v is left, want about %v", left, privateIdleTimeout)
	}
}

func TestPrivateSpace_TokenLookup(t *testing.T) {
	initLoginSessionTestState(t)
	const owner = uint64(7)
	t.Cleanup(func() {
		privateUnlockMu.Lock()
		privateUnlocks = map[string]time.Time{}
		privateUnlockMu.Unlock()
	})

	mac := sessionTokenForTest(t, owner, "mac")
	phone := sessionTokenForTest(t, owner, "phone")
	for _, token := range []string{mac, phone} {
		if err := RecordLoginSession(owner, token, "passkey", "ua", ""); err != nil {
			t.Fatal(err)
		}
	}
	if PrivateSpaceOpenForToken(mac) {
		t.Fatal("nothing is unlocked at the start")
	}

	macSession := LoginSessionIDForToken(mac)
	if macSession == "" || macSession == LoginSessionIDForToken(phone) {
		t.Fatal("each device must have its own login session")
	}
	UnlockPrivateSpace(macSession)
	if !PrivateSpaceOpenForToken(mac) {
		t.Error("the device that verified must have the private space open")
	}
	if PrivateSpaceOpenForToken(phone) {
		t.Error("another device of the same account must stay locked")
	}
	if PrivateSpaceOpenForToken("not-a-token") || PrivateSpaceOpenForToken("") {
		t.Error("an unknown token must not open the private space")
	}

	// The unlock follows the session through token rotation.
	rotated := sessionTokenForTest(t, owner, "mac-rotated")
	RotateLoginSession(mac, rotated)
	if !PrivateSpaceOpenForToken(rotated) {
		t.Error("the unlock must survive a token rotation of the same session")
	}

	// Signing the device out ends the unlock with the session.
	if err := RevokeLoginSession(owner, macSession); err != nil {
		t.Fatal(err)
	}
	if PrivateSpaceOpenForToken(rotated) || !PrivateSpaceUnlockedUntil(macSession).IsZero() {
		t.Error("a signed-out device must lose its unlock")
	}
}

func TestCheckChildItemAccess_HidesPrivateFolder(t *testing.T) {
	configurePrivateSpaceForTest(t, "/vault", "/docs/secret")

	idx := &indexing.Index{}
	idx.Path = privateTestSource
	listing := func(path string, folders ...string) *iteminfo.FileInfo {
		info := &iteminfo.FileInfo{Path: path}
		for _, name := range folders {
			info.Folders = append(info.Folders, iteminfo.ItemInfo{Name: name})
		}
		info.Files = []iteminfo.ExtendedItemInfo{{ItemInfo: iteminfo.ItemInfo{Name: "vault"}}, {ItemInfo: iteminfo.ItemInfo{Name: "notes.txt"}}}
		return info
	}
	names := func(info *iteminfo.FileInfo) []string {
		var out []string
		for _, f := range info.Folders {
			out = append(out, f.Name)
		}
		return out
	}

	UnlockPrivateSpace("session-of-owner")

	// By username the folder is always left out.
	root := listing("/", "vault", "docs", "public")
	if err := CheckChildItemAccess(root, idx, "owner"); err != nil {
		t.Fatal(err)
	}
	if got := names(root); len(got) != 2 || got[0] != "docs" || got[1] != "public" {
		t.Errorf("root folders by username = %v, want [docs public]", got)
	}
	if len(root.Files) != 1 || root.Files[0].Name != "notes.txt" {
		t.Errorf("root files by username = %+v, want only notes.txt", root.Files)
	}

	// For a request whose session is locked, the same.
	docs := listing("/docs/", "secret", "open")
	if err := CheckChildItemAccessFor(docs, idx, requestUser("owner", false)); err != nil {
		t.Fatal(err)
	}
	if got := names(docs); len(got) != 1 || got[0] != "open" {
		t.Errorf("/docs folders for a locked request = %v, want [open]", got)
	}

	// For the request of the unlocked session the folder is listed.
	root = listing("/", "vault", "docs", "public")
	if err := CheckChildItemAccessFor(root, idx, requestUser("owner", true)); err != nil {
		t.Fatal(err)
	}
	if got := names(root); len(got) != 3 {
		t.Errorf("root folders for the unlocked request = %v, want all three", got)
	}
}
