package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// The MCP server lets an assistant work on the mail of the accounts that
// are signed in: an MCP client connects to /mcp on the web UI port and
// sends an access token with every request.
//
// It is off until somebody switches it on in the web UI. The token is its
// only key and has nothing to do with the password of the web UI: whoever
// holds it can read all mail, and nothing else in the web UI.

const (
	mcpTokenPrefix = "mb_"
	// minMCPToken is the shortest token taken from the environment.
	minMCPToken = 24
	// mcpMaxBody holds a message of the largest size with its attachments
	// in base64, which is how they travel in a tool call.
	mcpMaxBody = 40 << 20
)

// MCPSettings are set in the web UI.
type MCPSettings struct {
	Enabled bool `json:"enabled"`
	// Change allows what a mail client does all day: marking, moving,
	// labels, folders, drafts and moving to the trash.
	Change bool `json:"change"`
	// Send allows sending mail.
	Send bool `json:"send"`
	// Delete allows removing messages for good.
	Delete bool `json:"delete"`
	// TokenHash is the SHA-256 of the access token, in hex. The token itself
	// is shown once and not kept.
	TokenHash string `json:"tokenHash,omitempty"`
}

// MCPStatus is what the web UI shows of the settings.
type MCPStatus struct {
	Enabled bool `json:"enabled"`
	Change  bool `json:"change"`
	Send    bool `json:"send"`
	Delete  bool `json:"delete"`
	// HasToken says that there is an access token.
	HasToken bool `json:"hasToken"`
	// TokenFixed says that the token comes from the environment.
	TokenFixed bool `json:"tokenFixed"`
}

// MCP serves the MCP endpoint and keeps its settings.
type MCP struct {
	path  string
	store *mailStore
	// fixed is the hash of the token from the environment, or empty.
	fixed string

	mu       sync.Mutex
	settings MCPSettings
	servers  map[mcpRights]*mcp.Server

	handler  http.Handler
	failures quiet
}

// mcpRights is what the tools may do.
type mcpRights struct{ change, send, delete bool }

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func NewMCP(cfg Config, store *mailStore) *MCP {
	m := &MCP{
		path:     filepath.Join(cfg.DataDir, "mcp.json"),
		store:    store,
		servers:  map[mcpRights]*mcp.Server{},
		failures: quiet{period: 15 * time.Minute},
		// What the switches are at until somebody sets them.
		settings: MCPSettings{Change: true, Send: true},
	}
	if cfg.MCPToken != "" {
		m.fixed = hashToken(cfg.MCPToken)
		// A token in the environment is a wish for the server to be on.
		m.settings.Enabled = true
	}

	data, err := os.ReadFile(m.path)
	if err == nil {
		var stored MCPSettings
		if err = json.Unmarshal(data, &stored); err == nil {
			m.settings = stored
		}
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("cannot use the MCP settings in %s, the MCP server stays off: %v", m.path, err)
		m.settings.Enabled = false
	}
	if st := m.Status(); st.Enabled && st.HasToken {
		log.Print("MCP server is on at /mcp of the web UI")
	}

	m.handler = mcp.NewStreamableHTTPHandler(m.server, &mcp.StreamableHTTPOptions{
		// Every request stands for itself and carries the token, so there is
		// nothing to keep between requests and nothing to lose in a restart.
		Stateless:           true,
		JSONResponse:        true,
		MaxRequestBodyBytes: mcpMaxBody,
		// That protection refuses requests that reach a loopback address
		// under another name, which is what a reverse proxy on the same
		// machine does. It guards servers without a sign-in against web
		// pages; this one takes no request without the token.
		DisableLocalhostProtection: true,
	})
	return m
}

// Status is what the web UI shows.
func (m *MCP) Status() MCPStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.settings
	return MCPStatus{Enabled: s.Enabled, Change: s.Change, Send: s.Send, Delete: s.Delete,
		HasToken: m.fixed != "" || s.TokenHash != "", TokenFixed: m.fixed != ""}
}

func (m *MCP) save(s MCPSettings) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(m.path+".tmp", data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(m.path+".tmp", m.path); err != nil {
		return err
	}
	m.settings = s
	return nil
}

// Set stores the switches. Switching the server on makes an access token if
// there is none, and returns it: that is the one time it can be read.
func (m *MCP) Set(enabled, change, send, del bool) (token string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	s := m.settings
	was := s
	s.Enabled, s.Change, s.Send, s.Delete = enabled, change, send, del
	if enabled && s.TokenHash == "" && m.fixed == "" {
		token = mcpTokenPrefix + randomToken(32)
		s.TokenHash = hashToken(token)
	}
	if err := m.save(s); err != nil {
		return "", err
	}
	if was.Enabled != s.Enabled {
		log.Printf("MCP server switched %s", map[bool]string{true: "on", false: "off"}[s.Enabled])
	}
	if s.Enabled && (was.Change != s.Change || was.Send != s.Send || was.Delete != s.Delete || !was.Enabled) {
		log.Printf("MCP server may change mail: %t, send mail: %t, delete for good: %t", s.Change, s.Send, s.Delete)
	}
	return token, nil
}

// NewToken replaces the access token. The old one stops working at once.
func (m *MCP) NewToken() (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.fixed != "" {
		return "", errors.New("the access token is set with MAILBRIDGE_MCP_TOKEN and cannot be changed here")
	}
	token := mcpTokenPrefix + randomToken(32)
	s := m.settings
	s.TokenHash = hashToken(token)
	if err := m.save(s); err != nil {
		return "", err
	}
	log.Print("MCP access token replaced")
	return token, nil
}

// allows says whether a request carries the access token.
func (m *MCP) allows(r *http.Request) bool {
	scheme, token, ok := strings.Cut(strings.TrimSpace(r.Header.Get("Authorization")), " ")
	token = strings.TrimSpace(token)
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return false
	}
	got := hashToken(token)

	m.mu.Lock()
	want := m.settings.TokenHash
	if m.fixed != "" {
		want = m.fixed
	}
	m.mu.Unlock()
	return want != "" && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func (m *MCP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !m.Status().Enabled {
		// Off looks like not there at all.
		http.NotFound(w, r)
		return
	}
	if !m.allows(r) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		if held, ok := m.failures.again(host); ok {
			what := "without an access token"
			if r.Header.Get("Authorization") != "" {
				what = "with an access token that is not the current one"
			}
			more := ""
			if held > 0 {
				more = " (" + strconv.Itoa(held) + " more since this was last reported)"
			}
			log.Printf("MCP: refused a request from %s %s%s", host, what, more)
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="mailbridge"`)
		writeError(w, http.StatusUnauthorized, "this MCP server needs the access token from the mailbridge web page, sent as \"Authorization: Bearer <token>\"")
		return
	}
	m.handler.ServeHTTP(w, r)
}

// server is the MCP server for a request: the one with the tools that the
// switches allow right now.
func (m *MCP) server(*http.Request) *mcp.Server {
	m.mu.Lock()
	defer m.mu.Unlock()

	rights := mcpRights{change: m.settings.Change, send: m.settings.Send, delete: m.settings.Delete}
	srv := m.servers[rights]
	if srv == nil {
		srv = newMailServer(m.store, rights)
		m.servers[rights] = srv
	}
	return srv
}

// routes adds what the web UI needs to set the MCP server up.
func (s *server) mcpRoutes(mux *http.ServeMux) {
	// The methods of MCP over HTTP, named one by one so that the pattern
	// goes along with the one for the pages.
	for _, method := range []string{"POST", "GET", "DELETE"} {
		mux.Handle(method+" /mcp", s.mcp)
	}

	mux.HandleFunc("POST /api/mcp", s.api(true, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Enabled bool `json:"enabled"`
			Change  bool `json:"change"`
			Send    bool `json:"send"`
			Delete  bool `json:"delete"`
		}
		if !readJSON(w, r, &req) {
			return
		}
		token, err := s.mcp.Set(req.Enabled, req.Change, req.Send, req.Delete)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "cannot store the settings: "+err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "token": token})
	}))

	mux.HandleFunc("POST /api/mcp/token", s.api(true, func(w http.ResponseWriter, _ *http.Request) {
		token, err := s.mcp.NewToken()
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "token": token})
	}))
}
