package state

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/gtsteffaniak/filebrowser/backend/internal/database/access"
	"github.com/gtsteffaniak/filebrowser/backend/internal/database/sqldb"
	fberrors "github.com/gtsteffaniak/filebrowser/backend/internal/errors"
	"github.com/gtsteffaniak/filebrowser/backend/internal/utils"
	"github.com/gtsteffaniak/go-logger/logger"
)

// LoginSession describes one signed-in browser. A session outlives its tokens:
// the session token is rotated on renew, and the record follows it by hash. The
// token itself is never stored.
type LoginSession struct {
	ID            string `json:"id"`
	UserID        uint64 `json:"userId"`
	// Tokens maps the hash of every session token issued to this session to that
	// token's expiry. Concurrent renews can leave more than two tokens valid at
	// once, and signing the device out has to revoke all of them.
	Tokens     map[string]int64 `json:"tokens"`
	Method     string           `json:"method"`
	UserAgent  string           `json:"userAgent"`
	IP         string           `json:"ip"`
	CreatedAt  int64            `json:"createdAt"`
	LastSeenAt int64            `json:"lastSeenAt"`
}

// expired reports whether every token of the session is past its expiry grace.
func (s *LoginSession) expired(now time.Time) bool {
	for _, expiresAt := range s.Tokens {
		if !access.TokenExpiredPastGrace(expiresAt, now) {
			return false
		}
	}
	return true
}

func (s *LoginSession) tokenHashes() []string {
	hashes := make([]string, 0, len(s.Tokens))
	for hash := range s.Tokens {
		hashes = append(hashes, hash)
	}
	return hashes
}

const (
	loginSessionsSettingKey = "loginSessions"
	loginSessionUserAgentMax = 300
	// loginSessionTouchInterval limits how often "last seen" is written to disk.
	loginSessionTouchInterval = 5 * time.Minute
)

var (
	loginSessionsMu     sync.Mutex
	loginSessions       map[string]*LoginSession // by session ID
	loginSessionsLoaded bool
)

// loadLoginSessionsNL reads the persisted sessions once. Callers hold loginSessionsMu.
// A read failure leaves the list unloaded, so a later save cannot overwrite the
// stored sessions with an empty list.
func loadLoginSessionsNL() error {
	if loginSessionsLoaded {
		return nil
	}
	loaded := make(map[string]*LoginSession)
	if sqlDb != nil {
		raw, err := sqlDb.GetSetting(loginSessionsSettingKey)
		switch {
		case err == nil:
			var stored []LoginSession
			if err := json.Unmarshal(raw, &stored); err != nil {
				logger.Errorf("failed to parse stored login sessions, starting with an empty list: %v", err)
			}
			for i := range stored {
				if stored[i].ID != "" && len(stored[i].Tokens) > 0 {
					loaded[stored[i].ID] = &stored[i]
				}
			}
		case !errors.Is(err, sqldb.ErrSettingNotFound):
			return fmt.Errorf("failed to load login sessions: %w", err)
		}
	}
	loginSessions = loaded
	loginSessionsLoaded = true
	return nil
}

// saveLoginSessionsNL prunes expired sessions and persists the rest. Callers hold loginSessionsMu.
func saveLoginSessionsNL() {
	now := time.Now()
	list := make([]LoginSession, 0, len(loginSessions))
	for id, sess := range loginSessions {
		for hash, expiresAt := range sess.Tokens {
			if access.TokenExpiredPastGrace(expiresAt, now) {
				delete(sess.Tokens, hash)
			}
		}
		if len(sess.Tokens) == 0 {
			delete(loginSessions, id)
			continue
		}
		list = append(list, *sess)
	}
	if sqlDb == nil {
		return
	}
	if err := sqlDb.SaveSetting(loginSessionsSettingKey, list); err != nil {
		logger.Errorf("failed to save login sessions: %v", err)
	}
}

// findLoginSessionNL returns the session a token hash belongs to. Callers hold loginSessionsMu.
func findLoginSessionNL(tokenHash string) *LoginSession {
	for _, sess := range loginSessions {
		if _, ok := sess.Tokens[tokenHash]; ok {
			return sess
		}
	}
	return nil
}

func newLoginSessionID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// LoginSessionIDForToken returns the ID of the session tokenString belongs to,
// or "" when it has no record.
func LoginSessionIDForToken(tokenString string) string {
	if tokenString == "" {
		return ""
	}
	tokenHash := utils.HashSHA256(tokenString)
	loginSessionsMu.Lock()
	defer loginSessionsMu.Unlock()
	if err := loadLoginSessionsNL(); err != nil {
		return ""
	}
	if sess := findLoginSessionNL(tokenHash); sess != nil {
		return sess.ID
	}
	return ""
}

// RecordLoginSession stores a session for a freshly issued session token. It is
// also used to adopt a valid token that has no record yet (issued before this
// feature existed); in that case the method is unknown to the caller.
func RecordLoginSession(userID uint64, tokenString, method, userAgent, ip string) error {
	if tokenString == "" || userID == 0 {
		return fmt.Errorf("invalid login session")
	}
	id, err := newLoginSessionID()
	if err != nil {
		return err
	}
	if len(userAgent) > loginSessionUserAgentMax {
		userAgent = userAgent[:loginSessionUserAgentMax]
	}
	now := time.Now().Unix()
	tokenHash := utils.HashSHA256(tokenString)

	loginSessionsMu.Lock()
	defer loginSessionsMu.Unlock()
	if err := loadLoginSessionsNL(); err != nil {
		return err
	}
	// Only a live session token of this user gets a record. Checked under the
	// lock, so a session revoked while its request was in flight is not re-created.
	if owner, isSession, ok := HashedTokenOwner(tokenString); !ok || !isSession || owner != userID || IsTokenRevoked(tokenString) {
		return nil
	}
	if findLoginSessionNL(tokenHash) != nil {
		return nil
	}
	loginSessions[id] = &LoginSession{
		ID:         id,
		UserID:     userID,
		Tokens:     map[string]int64{tokenHash: access.TokenExpiryUnix(tokenString)},
		Method:     method,
		UserAgent:  userAgent,
		IP:         ip,
		CreatedAt:  now,
		LastSeenAt: now,
	}
	saveLoginSessionsNL()
	return nil
}

// RotateLoginSession moves a session from a rotated-out token to its replacement.
func RotateLoginSession(oldToken, newToken string) {
	if oldToken == "" || newToken == "" || oldToken == newToken {
		return
	}
	oldHash := utils.HashSHA256(oldToken)

	loginSessionsMu.Lock()
	defer loginSessionsMu.Unlock()
	if err := loadLoginSessionsNL(); err != nil {
		logger.Errorf("%v", err)
		return
	}
	sess := findLoginSessionNL(oldHash)
	if sess == nil {
		return
	}
	sess.Tokens[utils.HashSHA256(newToken)] = access.TokenExpiryUnix(newToken)
	sess.LastSeenAt = time.Now().Unix()
	saveLoginSessionsNL()
}

// TouchLoginSession updates "last seen" for the session of tokenString and reports
// whether a session exists. The time is written to disk at most once per interval.
func TouchLoginSession(tokenString, ip string) bool {
	if tokenString == "" {
		return false
	}
	tokenHash := utils.HashSHA256(tokenString)
	now := time.Now()

	loginSessionsMu.Lock()
	defer loginSessionsMu.Unlock()
	if err := loadLoginSessionsNL(); err != nil {
		// Report the session as present so the caller does not record a duplicate.
		return true
	}
	sess := findLoginSessionNL(tokenHash)
	if sess == nil {
		return false
	}
	if now.Sub(time.Unix(sess.LastSeenAt, 0)) < loginSessionTouchInterval && sess.IP == ip {
		return true
	}
	sess.LastSeenAt = now.Unix()
	if ip != "" {
		sess.IP = ip
	}
	saveLoginSessionsNL()
	return true
}

// LoginSessionView is a session as shown to its owner. Token hashes stay server-side.
type LoginSessionView struct {
	ID         string `json:"id"`
	Method     string `json:"method"`
	UserAgent  string `json:"userAgent"`
	IP         string `json:"ip"`
	CreatedAt  int64  `json:"createdAt"`
	LastSeenAt int64  `json:"lastSeenAt"`
	Current    bool   `json:"current"`
}

// ListLoginSessions returns the unexpired sessions of userID, most recently used
// first. currentToken marks the session making the request.
func ListLoginSessions(userID uint64, currentToken string) []LoginSessionView {
	currentHash := ""
	if currentToken != "" {
		currentHash = utils.HashSHA256(currentToken)
	}
	now := time.Now()

	loginSessionsMu.Lock()
	defer loginSessionsMu.Unlock()
	views := []LoginSessionView{}
	if err := loadLoginSessionsNL(); err != nil {
		logger.Errorf("%v", err)
		return views
	}
	for _, sess := range loginSessions {
		if sess.UserID != userID || sess.expired(now) {
			continue
		}
		_, isCurrent := sess.Tokens[currentHash]
		views = append(views, LoginSessionView{
			ID:         sess.ID,
			Method:     sess.Method,
			UserAgent:  sess.UserAgent,
			IP:         sess.IP,
			CreatedAt:  sess.CreatedAt,
			LastSeenAt: sess.LastSeenAt,
			Current:    currentHash != "" && isCurrent,
		})
	}
	sort.Slice(views, func(i, j int) bool {
		if views[i].Current != views[j].Current {
			return views[i].Current
		}
		return views[i].LastSeenAt > views[j].LastSeenAt
	})
	return views
}

// revokeLoginSessionHashes invalidates the tokens of a session.
func revokeLoginSessionHashes(hashes ...string) error {
	if accessDb == nil {
		return fmt.Errorf("access storage not available")
	}
	for _, hash := range hashes {
		if hash == "" {
			continue
		}
		if err := accessDb.RevokeTokenHash(hash); err != nil {
			return err
		}
	}
	return nil
}

// RevokeLoginSession signs out one session of userID. It returns ErrNotExist when
// the session does not exist or belongs to someone else.
func RevokeLoginSession(userID uint64, sessionID string) error {
	loginSessionsMu.Lock()
	defer loginSessionsMu.Unlock()
	if err := loadLoginSessionsNL(); err != nil {
		return err
	}
	sess, ok := loginSessions[sessionID]
	if !ok || sess.UserID != userID {
		return fberrors.ErrNotExist
	}
	if err := revokeLoginSessionHashes(sess.tokenHashes()...); err != nil {
		return err
	}
	delete(loginSessions, sessionID)
	LockPrivateSpace(sessionID)
	saveLoginSessionsNL()
	return nil
}

// RevokeOtherLoginSessions signs out every session of userID except the one that
// holds currentToken. It revokes all of the user's session tokens, so sessions
// without a record are signed out too. It returns how many tokens were revoked.
func RevokeOtherLoginSessions(userID uint64, currentToken string) (int, error) {
	if accessDb == nil {
		return 0, fmt.Errorf("access storage not available")
	}
	if currentToken == "" {
		return 0, fmt.Errorf("current session token is required")
	}
	currentHash := utils.HashSHA256(currentToken)

	loginSessionsMu.Lock()
	defer loginSessionsMu.Unlock()
	if err := loadLoginSessionsNL(); err != nil {
		return 0, err
	}

	keep := map[string]bool{currentHash: true}
	current := findLoginSessionNL(currentHash)
	if current != nil {
		for hash := range current.Tokens {
			keep[hash] = true
		}
	}

	revoked := 0
	for _, hash := range accessDb.SessionTokenHashesForUser(userID) {
		if keep[hash] {
			continue
		}
		if err := accessDb.RevokeTokenHash(hash); err != nil {
			return revoked, err
		}
		revoked++
	}
	for id, sess := range loginSessions {
		if sess.UserID == userID && sess != current {
			delete(loginSessions, id)
			LockPrivateSpace(id)
		}
	}
	saveLoginSessionsNL()
	return revoked, nil
}

// EndLoginSessionForToken drops the session record of a token that was just
// revoked by logout.
func EndLoginSessionForToken(tokenString string) {
	if tokenString == "" {
		return
	}
	tokenHash := utils.HashSHA256(tokenString)

	loginSessionsMu.Lock()
	defer loginSessionsMu.Unlock()
	if err := loadLoginSessionsNL(); err != nil {
		logger.Errorf("%v", err)
		return
	}
	sess := findLoginSessionNL(tokenHash)
	if sess == nil {
		return
	}
	// The other tokens of a rotating session must not outlive the logout.
	if err := revokeLoginSessionHashes(sess.tokenHashes()...); err != nil {
		logger.Errorf("failed to revoke rotated session token on logout: %v", err)
	}
	delete(loginSessions, sess.ID)
	LockPrivateSpace(sess.ID)
	saveLoginSessionsNL()
}

// RemoveLoginSessionsForUser drops every session record of a deleted user.
func RemoveLoginSessionsForUser(userID uint64) {
	loginSessionsMu.Lock()
	defer loginSessionsMu.Unlock()
	if err := loadLoginSessionsNL(); err != nil {
		logger.Errorf("%v", err)
		return
	}
	changed := false
	for id, sess := range loginSessions {
		if sess.UserID == userID {
			delete(loginSessions, id)
			LockPrivateSpace(id)
			changed = true
		}
	}
	if changed {
		saveLoginSessionsNL()
	}
}
