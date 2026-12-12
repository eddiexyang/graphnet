package control

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
)

const (
	agentChallengeTTL   = time.Minute
	maxUsedChallenges   = 65536
	challengePayloadLen = 8 + 16
	challengeRawLen     = challengePayloadLen + sha256.Size
)

func (s *Server) issueChallenge(expires time.Time) string {
	var raw [challengeRawLen]byte
	binary.BigEndian.PutUint64(raw[:8], uint64(expires.UnixNano()))
	rand.Read(raw[8:challengePayloadLen])
	mac := hmac.New(sha256.New, s.challengeKey[:])
	mac.Write(raw[:challengePayloadLen])
	copy(raw[challengePayloadLen:], mac.Sum(nil))
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

func (s *Server) verifyChallenge(challenge string) ([16]byte, time.Time, bool) {
	var nonce [16]byte
	raw, err := base64.RawURLEncoding.DecodeString(challenge)
	if err != nil || len(raw) != challengeRawLen {
		return nonce, time.Time{}, false
	}
	mac := hmac.New(sha256.New, s.challengeKey[:])
	mac.Write(raw[:challengePayloadLen])
	if !hmac.Equal(mac.Sum(nil), raw[challengePayloadLen:]) {
		return nonce, time.Time{}, false
	}
	expires := time.Unix(0, int64(binary.BigEndian.Uint64(raw[:8])))
	if !time.Now().Before(expires) {
		return nonce, time.Time{}, false
	}
	copy(nonce[:], raw[8:challengePayloadLen])
	return nonce, expires, true
}

func (s *Server) agentChallenge(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil {
		fail(w, http.StatusUpgradeRequired, "HTTPS required")
		return
	}
	expires := time.Now().Add(agentChallengeTTL)
	challenge := s.issueChallenge(expires)
	respond(w, 200, map[string]any{"challenge": challenge, "expires_at": expires})
}

// recordUsedChallenge records a verified Agent challenge nonce so it succeeds at most once.
func (s *Server) recordUsedChallenge(nonce [16]byte, expires time.Time) bool {
	now := time.Now()
	s.challengeMu.Lock()
	defer s.challengeMu.Unlock()
	for n, exp := range s.usedChallenges {
		if !now.Before(exp) {
			delete(s.usedChallenges, n)
		}
	}
	if _, used := s.usedChallenges[nonce]; used {
		return false
	}
	if len(s.usedChallenges) >= maxUsedChallenges {
		return false
	}
	s.usedChallenges[nonce] = expires
	return true
}

// signedAgent identifies the Agent by ID, or by public key for an Agent that
// was registered by key and has not learned its ID yet.
func (s *Server) signedAgent(r *http.Request) (model.ID, ed25519.PublicKey, error) {
	if r.TLS == nil {
		return "", nil, errors.New("TLS required for agent challenge")
	}
	challenge := r.Header.Get(model.AgentChallengeHeader)
	signature, err := base64.RawURLEncoding.DecodeString(r.Header.Get(model.AgentSignatureHeader))
	if err != nil || challenge == "" || len(signature) != ed25519.SignatureSize {
		return "", nil, errors.New("agent signature required")
	}
	wsKey := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if r.URL.Path == "/api/v1/agent/control" && wsKey == "" {
		return "", nil, errors.New("WebSocket upgrade key required")
	}
	if strings.ContainsAny(challenge+r.Method+r.URL.Path+wsKey, "\r\n") {
		return "", nil, errors.New("invalid agent challenge fields")
	}
	id := model.ID(r.Header.Get(model.AgentIDHeader))
	var key ed25519.PublicKey
	if raw := r.Header.Get(model.AgentKeyHeader); raw != "" {
		var ok bool
		if key, ok = model.ParseAgentKey(raw); !ok || id != "" {
			return "", nil, errors.New("invalid agent key")
		}
	} else if err := id.Validate(); err != nil {
		return "", nil, err
	}
	nonce, expires, ok := s.verifyChallenge(challenge)
	if !ok {
		return "", nil, errors.New("unknown or expired agent challenge")
	}
	state, err := s.db.Read()
	if err != nil {
		return "", nil, err
	}
	for _, a := range state.Agents {
		if a.Revoked || len(a.PublicKey) != ed25519.PublicKeySize {
			continue
		}
		pub := ed25519.PublicKey(a.PublicKey)
		message := model.AgentChallengeMessage(a.ID, challenge, r.Method, r.URL.Path, wsKey)
		if key != nil {
			if !key.Equal(pub) {
				continue
			}
			message = model.AgentKeyChallengeMessage(key, challenge, r.Method, r.URL.Path, wsKey)
		} else if a.ID != id {
			continue
		}
		if ed25519.Verify(pub, message, signature) {
			if !s.recordUsedChallenge(nonce, expires) {
				return "", nil, errors.New("unknown or expired agent challenge")
			}
			return a.ID, pub, nil
		}
		break
	}
	return "", nil, errors.New("invalid agent signature")
}
