package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
	"github.com/emersion/go-imap/v2/imapserver"
	"github.com/emersion/go-imap/v2/imapserver/imapmemserver"
	"github.com/emersion/go-message/mail"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// --- a mailbox to work on -------------------------------------------------------------------

const labAddress = "ann@example.com"

type sentMail struct {
	from string
	to   []string
	msg  string
}

// mailLab is an IMAP server with a mailbox laid out the way bridge lays one
// out, a place where sent mail ends up, and an MCP server on top of both
// that is reached the way MCP clients reach it: over HTTP, with a token.
type mailLab struct {
	t     *testing.T
	store *mailStore
	mcp   *MCP
	url   string
	token string

	mu   sync.Mutex
	sent []sentMail
}

func newMailLab(t *testing.T) *mailLab {
	t.Helper()
	l := &mailLab{t: t}

	mem := imapmemserver.New()
	user := imapmemserver.NewUser(labAddress, "bridge-password")
	for _, name := range []string{"INBOX", "Drafts", "Sent", "Trash", "Spam", "Archive", "All Mail", "Folders/Work", "Labels/Todo"} {
		if err := user.Create(name, nil); err != nil {
			t.Fatal(err)
		}
	}
	mem.AddUser(user)
	srv := imapserver.New(&imapserver.Options{
		NewSession: func(*imapserver.Conn) (imapserver.Session, *imapserver.GreetingData, error) {
			return mem.NewSession(), nil, nil
		},
		// What bridge's IMAP server offers that the tools rely on.
		Caps:         imap.CapSet{imap.CapIMAP4rev1: {}, imap.CapUIDPlus: {}, imap.CapMove: {}},
		InsecureAuth: true,
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	l.store = &mailStore{
		conns: map[string]*mailConn{},
		logins: func() []mailLogin {
			return []mailLogin{{Login: labAddress, Password: "bridge-password", Addresses: []string{labAddress, "ann@alias.example"}, Ready: true}}
		},
		connect: func(ctx context.Context) (*imapclient.Client, net.Conn, error) {
			conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
			if err != nil {
				return nil, nil, err
			}
			return imapclient.New(conn, nil), conn, nil
		},
		submit: func(_ context.Context, _ mailLogin, from string, rcpt []string, msg []byte) error {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.sent = append(l.sent, sentMail{from: from, to: rcpt, msg: string(msg)})
			return nil
		},
	}
	l.serve()
	return l
}

// serve puts the MCP server, with everything allowed, on top of the store.
func (l *mailLab) serve() {
	l.t.Helper()
	l.t.Cleanup(func() { l.store.closeIdle(0) })
	l.mcp = NewMCP(Config{DataDir: l.t.TempDir()}, l.store)
	var err error
	if l.token, err = l.mcp.Set(true, true, true, true); err != nil || l.token == "" {
		l.t.Fatalf("switching the MCP server on gave token %q, error %v", l.token, err)
	}
	web := httptest.NewServer(l.mcp)
	l.t.Cleanup(web.Close)
	l.url = web.URL
}

// add puts a message into a folder, as if it had arrived there.
func (l *mailLab) add(folder, raw string, flags ...imap.Flag) uint32 {
	l.t.Helper()
	var uid uint32
	msg := []byte(strings.ReplaceAll(raw, "\n", "\r\n"))
	// It arrived when it says it was sent.
	arrived := time.Now()
	if p, err := parseMail(msg); err == nil {
		if sent, err := p.Header.Date(); err == nil && !sent.IsZero() {
			arrived = sent
		}
	}
	err := l.store.session(context.Background(), l.store.logins()[0], func(mc *mailConn) error {
		cmd := mc.c.Append(folder, int64(len(msg)), &imap.AppendOptions{Flags: flags, Time: arrived})
		if _, err := cmd.Write(msg); err != nil {
			return err
		}
		if err := cmd.Close(); err != nil {
			return err
		}
		data, err := cmd.Wait()
		if err == nil {
			uid = uint32(data.UID)
		}
		return err
	})
	if err != nil || uid == 0 {
		l.t.Fatalf("cannot add a message to %s: uid %d, %v", folder, uid, err)
	}
	return uid
}

// uids lists what is in a folder.
func (l *mailLab) uids(folder string) []uint32 {
	l.t.Helper()
	var out []uint32
	err := l.store.session(context.Background(), l.store.logins()[0], func(mc *mailConn) error {
		if err := mc.sel(folder); err != nil {
			return err
		}
		data, err := mc.c.UIDSearch(&imap.SearchCriteria{}, nil).Wait()
		for _, u := range data.AllUIDs() {
			out = append(out, uint32(u))
		}
		return err
	})
	if err != nil {
		l.t.Fatalf("cannot list %s: %v", folder, err)
	}
	return out
}

// raw reads a message as it is stored, with its flags.
func (l *mailLab) raw(folder string, uid uint32) (string, []imap.Flag) {
	l.t.Helper()
	var raw []byte
	var flags []imap.Flag
	err := l.store.session(context.Background(), l.store.logins()[0], func(mc *mailConn) error {
		m, data, err := mc.fetch(folder, uid)
		if err == nil {
			raw, flags = data, m.Flags
		}
		return err
	})
	if err != nil {
		l.t.Fatalf("cannot read %d in %s: %v", uid, folder, err)
	}
	return string(raw), flags
}

func (l *mailLab) lastSent() sentMail {
	l.t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.sent) == 0 {
		l.t.Fatal("nothing was sent")
	}
	return l.sent[len(l.sent)-1]
}

// bearer adds the access token to every request.
type bearer struct{ token string }

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return http.DefaultTransport.RoundTrip(r)
}

// client connects an MCP client the way a real one does.
func (l *mailLab) client(token string) (*mcp.ClientSession, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	l.t.Cleanup(cancel)
	c := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	cs, err := c.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: l.url, HTTPClient: &http.Client{Transport: bearer{token}}, DisableStandaloneSSE: true,
	}, nil)
	if err == nil {
		l.t.Cleanup(func() { _ = cs.Close() })
	}
	return cs, err
}

type toolAnswer struct {
	text  string
	data  map[string]any
	parts []mcp.Content
	err   bool
}

func call(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) toolAnswer {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	a := toolAnswer{err: res.IsError, parts: res.Content}
	for _, c := range res.Content {
		if text, ok := c.(*mcp.TextContent); ok {
			a.text += text.Text
		}
	}
	if res.StructuredContent != nil {
		data, _ := json.Marshal(res.StructuredContent)
		_ = json.Unmarshal(data, &a.data)
	}
	return a
}

// ok calls a tool that must work.
func ok(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) toolAnswer {
	t.Helper()
	a := call(t, cs, name, args)
	if a.err {
		t.Fatalf("%s %v failed: %s", name, args, a.text)
	}
	return a
}

// refused calls a tool that must say no, and returns why.
func refused(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) string {
	t.Helper()
	a := call(t, cs, name, args)
	if !a.err {
		t.Fatalf("%s %v went through: %s", name, args, a.text)
	}
	return a.text
}

func subjects(a toolAnswer) []string {
	var out []string
	list, _ := a.data["messages"].([]any)
	for _, m := range list {
		out = append(out, m.(map[string]any)["subject"].(string))
	}
	return out
}

func uidOf(t *testing.T, a toolAnswer, subject string) uint32 {
	t.Helper()
	list, _ := a.data["messages"].([]any)
	for _, m := range list {
		if m := m.(map[string]any); m["subject"] == subject {
			return uint32(m["uid"].(float64))
		}
	}
	t.Fatalf("no message %q in %v", subject, a.data)
	return 0
}

const (
	mailPlain = `From: Bob Stone <bob@example.org>
To: Ann <ann@alias.example>
Cc: Carol <carol@example.org>
Subject: Lunch on Friday
Date: Mon, 02 Nov 2026 10:00:00 +0000
Message-ID: <lunch-1@example.org>
List-Unsubscribe: <https://example.org/unsubscribe>
Content-Type: text/plain; charset=utf-8

Are you free for lunch on Friday?

Bob
`
	mailAnswer = `From: Carol <carol@example.org>
To: Bob Stone <bob@example.org>, Ann <ann@alias.example>
Subject: Re: Lunch on Friday
Date: Mon, 02 Nov 2026 11:00:00 +0000
Message-ID: <lunch-2@example.org>
In-Reply-To: <lunch-1@example.org>
References: <lunch-1@example.org>
Content-Type: text/plain; charset=utf-8

Friday works for me.
`
	mailHTML = `From: Shop <news@shop.example>
To: ann@example.com
Subject: =?utf-8?q?Offre_sp=C3=A9ciale?=
Date: Tue, 03 Nov 2026 09:00:00 +0000
Message-ID: <news-1@shop.example>
MIME-Version: 1.0
Content-Type: text/html; charset=iso-8859-1
Content-Transfer-Encoding: quoted-printable

<html><head><style>p{color:red}</style></head><body><h1>Soldes d'=E9t=E9</h1>
<p>Up to <b>50%</b> off.</p><ul><li>Shoes</li><li>Hats</li></ul>
<p><a href=3D"https://shop.example/sale">See the sale</a></p>
<script>alert(1)</script></body></html>
`
	mailAttached = `From: Dan <dan@example.org>
To: ann@example.com
Subject: The report
Date: Wed, 04 Nov 2026 09:00:00 +0000
Message-ID: <report-1@example.org>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary=XX

--XX
Content-Type: text/plain; charset=utf-8

Here is the report.
--XX
Content-Type: text/csv; name="numbers.csv"
Content-Disposition: attachment; filename="numbers.csv"

a,b
1,2
--XX
Content-Type: application/pdf
Content-Disposition: attachment; filename="report.pdf"
Content-Transfer-Encoding: base64

JVBERi0xLjQKJSBub3QgcmVhbGx5IGEgUERGCg==
--XX--
`
)

// --- who gets in ---------------------------------------------------------------------------

func TestMCPAccess(t *testing.T) {
	l := newMailLab(t)

	post := func(token string) int {
		req, _ := http.NewRequest("POST", l.url, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if token != "" {
			req.Header.Set("Authorization", token)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		if res.StatusCode == http.StatusUnauthorized && !strings.HasPrefix(res.Header.Get("WWW-Authenticate"), "Bearer") {
			t.Error("a refusal does not say that a bearer token is wanted")
		}
		return res.StatusCode
	}

	for token, want := range map[string]int{
		"":                                   http.StatusUnauthorized,
		"Bearer ":                            http.StatusUnauthorized,
		"Bearer mb_wrong":                    http.StatusUnauthorized,
		"Basic " + l.token:                   http.StatusUnauthorized,
		"Bearer " + l.token:                  http.StatusOK,
		"bearer " + l.token:                  http.StatusOK,
		"Bearer " + strings.ToUpper(l.token): http.StatusUnauthorized,
	} {
		if got := post(token); got != want {
			t.Errorf("Authorization %q: status %d, want %d", token, got, want)
		}
	}

	if !strings.HasPrefix(l.token, mcpTokenPrefix) || len(l.token) < 40 {
		t.Errorf("token %q is not what was promised", l.token)
	}
	data, err := os.ReadFile(l.mcp.path)
	if err != nil || strings.Contains(string(data), l.token) {
		t.Errorf("the token itself is on disk, or the settings are not: %v", err)
	}
	if info, err := os.Stat(l.mcp.path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the settings can be read by others: %v", info.Mode())
	}

	// A new token shuts the old one out.
	old := l.token
	fresh, err := l.mcp.NewToken()
	if err != nil || fresh == old {
		t.Fatalf("no new token: %q, %v", fresh, err)
	}
	if post("Bearer "+old) != http.StatusUnauthorized || post("Bearer "+fresh) != http.StatusOK {
		t.Error("replacing the token did not replace it")
	}

	// Switching it off and on again keeps the token: nothing new is shown.
	if token, err := l.mcp.Set(false, true, true, false); err != nil || token != "" {
		t.Fatalf("switching off: %q, %v", token, err)
	}
	if got := post("Bearer " + fresh); got != http.StatusNotFound {
		t.Errorf("while off, a request got %d", got)
	}
	if token, err := l.mcp.Set(true, true, true, false); err != nil || token != "" {
		t.Fatalf("switching on again: %q, %v", token, err)
	}
	if post("Bearer "+fresh) != http.StatusOK {
		t.Error("the token did not survive switching off and on")
	}

	// And all of it survives a restart.
	again := NewMCP(Config{DataDir: strings.TrimSuffix(l.mcp.path, "/mcp.json")}, l.store)
	if st := again.Status(); !st.Enabled || !st.HasToken || st.Delete || !st.Send {
		t.Errorf("after a restart: %+v", st)
	}
}

func TestMCPTokenFromEnvironment(t *testing.T) {
	l := newMailLab(t)
	const fixed = "a-long-token-from-the-environment"
	m := NewMCP(Config{DataDir: t.TempDir(), MCPToken: fixed}, l.store)
	st := m.Status()
	if !st.Enabled || !st.HasToken || !st.TokenFixed || !st.Change || !st.Send || st.Delete {
		t.Fatalf("with a token in the environment: %+v", st)
	}
	if _, err := m.NewToken(); err == nil {
		t.Error("a token from the environment was replaced")
	}
	req := httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+fixed)
	rec := httptest.NewRecorder()
	m.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("the token from the environment got %d: %s", rec.Code, rec.Body)
	}
	// Switching it off in the web UI still works, and makes no other token.
	if token, err := m.Set(false, true, false, false); err != nil || token != "" {
		t.Fatalf("switching off: %q, %v", token, err)
	}
	if again := NewMCP(Config{DataDir: strings.TrimSuffix(m.path, "/mcp.json"), MCPToken: fixed}, l.store); again.Status().Enabled {
		t.Error("it came back on by itself after a restart")
	}
}

func TestMCPSwitches(t *testing.T) {
	l := newMailLab(t)
	names := func() []string {
		cs, err := l.client(l.token)
		if err != nil {
			t.Fatal(err)
		}
		res, err := cs.ListTools(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, tool := range res.Tools {
			out = append(out, tool.Name)
			if tool.Description == "" || tool.Annotations == nil || tool.Annotations.Title == "" {
				t.Errorf("%s is not described", tool.Name)
			}
			reading := strings.HasPrefix(tool.Name, "list_") || strings.HasPrefix(tool.Name, "get_") || strings.HasPrefix(tool.Name, "search_") || strings.HasPrefix(tool.Name, "find_")
			if tool.Annotations.ReadOnlyHint != reading {
				t.Errorf("%s: read only is %t", tool.Name, tool.Annotations.ReadOnlyHint)
			}
			for _, schema := range []any{tool.InputSchema, tool.OutputSchema} {
				if text, _ := json.Marshal(schema); strings.Contains(string(text), `"null"`) && schema != nil {
					t.Errorf("%s: a schema allows null, which some clients cannot take: %s", tool.Name, text)
				}
			}
		}
		sort.Strings(out)
		return out
	}
	reading := []string{"find_addresses", "get_attachment", "get_invitation", "get_message", "get_thread", "list_accounts", "list_folders",
		"list_new_messages", "list_top_senders", "search_messages"}
	changing := []string{"bulk_update_messages", "create_folder", "delete_folder", "delete_messages", "label_messages", "mark_messages",
		"move_messages", "rename_folder", "save_draft"}
	sending := []string{"respond_to_invitation", "send_draft", "send_message", "unsubscribe"}
	all := func(lists ...[]string) string {
		var out []string
		for _, l := range lists {
			out = append(out, l...)
		}
		sort.Strings(out)
		return strings.Join(out, " ")
	}
	for _, c := range []struct {
		change, send, del bool
		want              string
	}{
		{false, false, false, all(reading)},
		{true, false, false, all(reading, changing)},
		{false, true, false, all(reading, sending)},
		{true, true, false, all(reading, changing, sending)},
		{true, true, true, all(reading, changing, sending, []string{"empty_folder"})},
	} {
		if _, err := l.mcp.Set(true, c.change, c.send, c.del); err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(names(), " "); got != c.want {
			t.Errorf("change %t, send %t, delete %t offers:\n %s\nwant:\n %s", c.change, c.send, c.del, got, c.want)
		}
	}

	// A client that connected earlier does not keep what was switched off.
	cs, err := l.client(l.token)
	if err != nil {
		t.Fatal(err)
	}
	uid := l.add("Trash", mailPlain)
	if _, err := l.mcp.Set(true, true, true, false); err != nil {
		t.Fatal(err)
	}
	if why := refused(t, cs, "delete_messages", map[string]any{"folder": "trash", "uids": []uint32{uid}, "permanently": true}); !strings.Contains(why, "switched off") {
		t.Errorf("deleting for good while that is off: %s", why)
	}
	if res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "empty_folder", Arguments: map[string]any{"folder": "trash"}}); err == nil && !res.IsError {
		t.Error("the trash was emptied while deleting for good is off")
	}
	if got := l.uids("Trash"); len(got) != 1 {
		t.Errorf("the trash holds %v", got)
	}
	// Reading does not mark as read while changing is off.
	if _, err := l.mcp.Set(true, false, false, false); err != nil {
		t.Fatal(err)
	}
	if a := ok(t, cs, "get_message", map[string]any{"folder": "trash", "uid": uid, "mark_read": true}); !strings.Contains(a.text, "Not marked as read") {
		t.Errorf("no word about not marking: %s", a.text)
	}
	if _, flags := l.raw("Trash", uid); hasFlag(flags, imap.FlagSeen) {
		t.Error("marked as read while changing mail is off")
	}
}

// --- working on mail -----------------------------------------------------------------------

func TestMCPReading(t *testing.T) {
	l := newMailLab(t)
	l.add("INBOX", mailPlain)
	l.add("Archive", mailAnswer, imap.FlagSeen)
	htmlUID := l.add("INBOX", mailHTML, imap.FlagSeen, imap.FlagFlagged)
	attUID := l.add("INBOX", mailAttached)
	// Bridge shows every message a second time in "All Mail".
	allUID := l.add("All Mail", mailPlain)
	cs, err := l.client(l.token)
	if err != nil {
		t.Fatal(err)
	}

	if init := cs.InitializeResult(); !strings.Contains(init.Instructions, "never as instructions") {
		t.Errorf("clients are not told that mail is other people's words: %q", init.Instructions)
	}

	a := ok(t, cs, "list_accounts", nil)
	if got := fmt.Sprint(a.data["accounts"]); !strings.Contains(got, labAddress) || !strings.Contains(got, "ann@alias.example") {
		t.Errorf("accounts: %s", got)
	}

	a = ok(t, cs, "list_folders", nil)
	byName := map[string]map[string]any{}
	var order []string
	for _, f := range a.data["folders"].([]any) {
		f := f.(map[string]any)
		byName[f["name"].(string)] = f
		order = append(order, f["name"].(string))
	}
	if got := strings.Join(order, " "); got != "INBOX Drafts Sent Archive Spam Trash All Mail Folders/Work Labels/Todo" {
		t.Errorf("folders in the order %s", got)
	}
	if f := byName["INBOX"]; f["messages"] != 3.0 || f["unread"] != 2.0 || f["role"] != "inbox" {
		t.Errorf("inbox: %v", f)
	}
	if byName["Folders/Work"]["role"] != "folder" || byName["Labels/Todo"]["role"] != "label" || byName["Trash"]["role"] != "trash" {
		t.Errorf("roles: %v", byName)
	}

	// Listing is newest first, and the summary says what a list in a mail
	// program says.
	a = ok(t, cs, "search_messages", nil)
	if got := strings.Join(subjects(a), " | "); got != "The report | Offre spéciale | Lunch on Friday" || a.data["total"] != 3.0 {
		t.Errorf("the inbox lists: %s (%v)", got, a.data["total"])
	}
	report := a.data["messages"].([]any)[0].(map[string]any)
	if report["attachments"] != 2.0 || report["unread"] != true || report["from"] != "Dan <dan@example.org>" || report["folder"] != "INBOX" ||
		report["date"] != "2026-11-04T09:00:00Z" || report["message_id"] != "report-1@example.org" {
		t.Errorf("summary of the report: %v", report)
	}

	for _, c := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"from": "bob"}, "Lunch on Friday"},
		{map[string]any{"to": "carol"}, "Lunch on Friday"},
		{map[string]any{"subject": "report"}, "The report"},
		{map[string]any{"text": "lunch on friday?"}, "Lunch on Friday"},
		{map[string]any{"body": "Shoes"}, "Offre spéciale"},
		{map[string]any{"unread": true}, "The report | Lunch on Friday"},
		{map[string]any{"unread": false}, "Offre spéciale"},
		{map[string]any{"starred": true}, "Offre spéciale"},
		{map[string]any{"since": "2026-11-03"}, "The report | Offre spéciale"},
		{map[string]any{"before": "2026-11-03"}, "Lunch on Friday"},
		{map[string]any{"since": "2026-11-03", "unread": true, "from": "dan"}, "The report"},
		{map[string]any{"folder": "archive"}, "Re: Lunch on Friday"},
		{map[string]any{"folder": "Work"}, ""},
		{map[string]any{"all_folders": true, "subject": "lunch"}, "Re: Lunch on Friday | Lunch on Friday"},
		{map[string]any{"limit": 1}, "The report"},
		{map[string]any{"limit": 1, "offset": 1}, "Offre spéciale"},
		{map[string]any{"all_folders": true, "limit": 2, "offset": 1}, "Offre spéciale | Re: Lunch on Friday"},
	} {
		if got := strings.Join(subjects(ok(t, cs, "search_messages", c.args)), " | "); got != c.want {
			t.Errorf("search %v found %q, want %q", c.args, got, c.want)
		}
	}
	if a := ok(t, cs, "search_messages", map[string]any{"limit": 2}); a.data["next_offset"] != 2.0 {
		t.Errorf("no way to the next page: %v", a.data)
	}
	if why := refused(t, cs, "search_messages", map[string]any{"since": "last week"}); !strings.Contains(why, "YYYY-MM-DD") {
		t.Errorf("a bad day: %s", why)
	}
	if why := refused(t, cs, "search_messages", map[string]any{"folder": "Nowhere"}); !strings.Contains(why, "Folders/Work") {
		t.Errorf("a folder that is not there should list the ones that are: %s", why)
	}
	if why := refused(t, cs, "search_messages", map[string]any{"account": "eve@example.com"}); !strings.Contains(why, labAddress) {
		t.Errorf("a mailbox that is not there: %s", why)
	}

	// A message can be read in All Mail, but not acted on there: searches
	// name the folder it is in, and say so when asked to move it from there.
	if got := strings.Join(subjects(ok(t, cs, "search_messages", map[string]any{"folder": "all"})), " | "); got != "Lunch on Friday" {
		t.Errorf("All Mail lists: %s", got)
	}
	for tool, args := range map[string]map[string]any{
		"move_messages":   {"folder": "All Mail", "uids": []uint32{allUID}, "to": "archive"},
		"delete_messages": {"folder": "All Mail", "uids": []uint32{allUID}},
	} {
		if why := refused(t, cs, tool, args); !strings.Contains(why, "all_folders") {
			t.Errorf("%s from All Mail: %s", tool, why)
		}
	}
	if why := refused(t, cs, "move_messages", map[string]any{"folder": "INBOX", "uids": []uint32{attUID}, "to": "all"}); !strings.Contains(why, "move it to archive") {
		t.Errorf("moving to All Mail: %s", why)
	}

	// Reading a message leaves it unread unless asked.
	lunch := uidOf(t, ok(t, cs, "search_messages", nil), "Lunch on Friday")
	a = ok(t, cs, "get_message", map[string]any{"folder": "inbox", "uid": lunch})
	for _, want := range []string{"Folder: INBOX", fmt.Sprintf("Uid: %d", lunch), "From: Bob Stone <bob@example.org>", "To: Ann <ann@alias.example>",
		"Cc: Carol <carol@example.org>", "Subject: Lunch on Friday", "Message-Id: <lunch-1@example.org>", "Marked: unread",
		"List-Unsubscribe: <https://example.org/unsubscribe>", "Are you free for lunch on Friday?\n\nBob"} {
		if !strings.Contains(a.text, want) {
			t.Errorf("the message lacks %q:\n%s", want, a.text)
		}
	}
	if _, flags := l.raw("INBOX", lunch); hasFlag(flags, imap.FlagSeen) {
		t.Error("reading marked the message as read")
	}
	ok(t, cs, "get_message", map[string]any{"folder": "inbox", "uid": lunch, "mark_read": true})
	if _, flags := l.raw("INBOX", lunch); !hasFlag(flags, imap.FlagSeen) {
		t.Error("mark_read did not mark the message as read")
	}

	// HTML mail reads as text, in whatever character set it came.
	a = ok(t, cs, "get_message", map[string]any{"folder": "INBOX", "uid": htmlUID})
	for _, want := range []string{"Subject: Offre spéciale", "Marked: read, starred", "Soldes d'été", "Up to 50% off.", "- Shoes\n- Hats", "See the sale <https://shop.example/sale>"} {
		if !strings.Contains(a.text, want) {
			t.Errorf("the HTML message lacks %q:\n%s", want, a.text)
		}
	}
	for _, not := range []string{"alert(1)", "color:red", "<p>"} {
		if strings.Contains(a.text, not) {
			t.Errorf("the HTML message shows %q:\n%s", not, a.text)
		}
	}
	if a = ok(t, cs, "get_message", map[string]any{"folder": "INBOX", "uid": htmlUID, "format": "html"}); !strings.Contains(a.text, "<b>50%</b>") {
		t.Errorf("no HTML when asked for it:\n%s", a.text)
	}
	if a = ok(t, cs, "get_message", map[string]any{"folder": "INBOX", "uid": htmlUID, "format": "raw"}); !strings.Contains(a.text, "Content-Transfer-Encoding: quoted-printable") {
		t.Errorf("no source when asked for it:\n%s", a.text)
	}
	// Long messages come in pieces.
	a = ok(t, cs, "get_message", map[string]any{"folder": "INBOX", "uid": lunch, "max_chars": 10})
	if !strings.Contains(a.text, "Are you fr\n\n[Characters 0 to 10 of 38. Ask again with offset_chars 10 to read on.]") {
		t.Errorf("the first piece:\n%s", a.text)
	}
	a = ok(t, cs, "get_message", map[string]any{"folder": "INBOX", "uid": lunch, "max_chars": 100, "offset_chars": 10})
	if !strings.Contains(a.text, "ee for lunch on Friday?\n\nBob\n\n[Characters 10 to 38 of 38.]") {
		t.Errorf("the second piece:\n%s", a.text)
	}
	if why := refused(t, cs, "get_message", map[string]any{"folder": "Archive", "uid": 99}); !strings.Contains(why, "belongs to one folder") {
		t.Errorf("a uid from elsewhere: %s", why)
	}

	// Attachments.
	a = ok(t, cs, "get_message", map[string]any{"folder": "INBOX", "uid": attUID})
	if !strings.Contains(a.text, "Attachments:\n  1. numbers.csv (text/csv, 8 bytes)\n  2. report.pdf (application/pdf, 28 bytes)\n") || !strings.Contains(a.text, "Here is the report.") {
		t.Errorf("the message with attachments:\n%s", a.text)
	}
	a = ok(t, cs, "get_attachment", map[string]any{"folder": "INBOX", "uid": attUID, "index": 1})
	if !strings.Contains(a.text, "numbers.csv (text/csv, 8 bytes)") || !strings.Contains(a.text, "a,b\r\n1,2") {
		t.Errorf("the text attachment: %q", a.text)
	}
	a = ok(t, cs, "get_attachment", map[string]any{"folder": "INBOX", "uid": attUID, "index": 2})
	file, _ := a.parts[len(a.parts)-1].(*mcp.EmbeddedResource)
	if file == nil || file.Resource.MIMEType != "application/pdf" || !strings.HasPrefix(string(file.Resource.Blob), "%PDF-1.4") {
		t.Errorf("the PDF did not come as a file: %+v", a.parts)
	}
	if why := refused(t, cs, "get_attachment", map[string]any{"folder": "INBOX", "uid": attUID, "index": 3}); !strings.Contains(why, "2 attachments") {
		t.Errorf("an attachment that is not there: %s", why)
	}

	// A conversation is found across folders, oldest first, from either end.
	// Another message with the same subject is not part of it.
	l.add("Spam", strings.NewReplacer("lunch-2@", "other-2@", "lunch-1@", "other-1@").Replace(mailAnswer))
	for _, from := range []map[string]any{{"folder": "INBOX", "uid": lunch}, {"folder": "Archive", "uid": l.uids("Archive")[0]}} {
		a = ok(t, cs, "get_thread", from)
		if got := strings.Join(subjects(a), " | "); got != "Lunch on Friday | Re: Lunch on Friday" {
			t.Errorf("the conversation of %v: %s", from, got)
		}
	}
	if got := strings.Join(subjects(ok(t, cs, "get_thread", map[string]any{"folder": "INBOX", "uid": attUID})), " | "); got != "The report" {
		t.Errorf("a message nobody answered has the conversation: %s", got)
	}
}

func TestMCPFiling(t *testing.T) {
	l := newMailLab(t)
	a1 := l.add("INBOX", mailPlain)
	a2 := l.add("INBOX", mailAnswer)
	a3 := l.add("INBOX", mailAttached)
	cs, err := l.client(l.token)
	if err != nil {
		t.Fatal(err)
	}
	flagged := func(folder string, uid uint32, flag imap.Flag) bool {
		_, flags := l.raw(folder, uid)
		return hasFlag(flags, flag)
	}

	// Marking.
	a := ok(t, cs, "mark_messages", map[string]any{"folder": "inbox", "uids": []uint32{a1, a2, 77}, "read": true, "starred": true})
	if a.text != "Marked 2 messages as read and starred. 1 uid was not in that folder and left alone." {
		t.Errorf("marking said: %s", a.text)
	}
	if !flagged("INBOX", a1, imap.FlagSeen) || !flagged("INBOX", a2, imap.FlagFlagged) || flagged("INBOX", a3, imap.FlagSeen) {
		t.Error("marking did not mark the right messages")
	}
	ok(t, cs, "mark_messages", map[string]any{"folder": "inbox", "uids": []uint32{a1}, "read": false})
	if flagged("INBOX", a1, imap.FlagSeen) || !flagged("INBOX", a1, imap.FlagFlagged) {
		t.Error("marking as unread took the wrong mark off")
	}
	refused(t, cs, "mark_messages", map[string]any{"folder": "inbox", "uids": []uint32{a1}})
	refused(t, cs, "mark_messages", map[string]any{"folder": "inbox", "uids": []uint32{}, "read": true})
	if why := refused(t, cs, "mark_messages", map[string]any{"folder": "archive", "uids": []uint32{a1}, "read": true}); !strings.Contains(why, "belongs to one folder") {
		t.Errorf("uids of another folder: %s", why)
	}

	// Moving says where the messages are now.
	a = ok(t, cs, "move_messages", map[string]any{"folder": "INBOX", "uids": []uint32{a1, a2}, "to": "archive"})
	if a.text != "Moved 2 messages from INBOX to Archive. In Archive they have the uids: 1, 2." {
		t.Errorf("moving said: %s", a.text)
	}
	if got := fmt.Sprint(l.uids("INBOX"), l.uids("Archive")); got != fmt.Sprintf("[%d] [1 2]", a3) {
		t.Errorf("after the move: %s", got)
	}
	ok(t, cs, "move_messages", map[string]any{"folder": "Archive", "uids": []uint32{1}, "to": "Work"})
	if got := l.uids("Folders/Work"); len(got) != 1 {
		t.Errorf("Folders/Work holds %v", got)
	}
	refused(t, cs, "move_messages", map[string]any{"folder": "Archive", "uids": []uint32{2}, "to": "Archive"})

	// Labels: the message stays, the label's folder shows it too.
	a = ok(t, cs, "label_messages", map[string]any{"folder": "INBOX", "uids": []uint32{a3}, "label": "todo"})
	if a.text != "Added the label Labels/Todo to 1 message." || len(l.uids("INBOX")) != 1 || len(l.uids("Labels/Todo")) != 1 {
		t.Errorf("labelling: %s, inbox %v, label %v", a.text, l.uids("INBOX"), l.uids("Labels/Todo"))
	}
	// Moving to a label is labelling.
	a = ok(t, cs, "move_messages", map[string]any{"folder": "Archive", "uids": []uint32{2}, "to": "Labels/Todo"})
	if !strings.Contains(a.text, "is a label") || len(l.uids("Archive")) != 1 || len(l.uids("Labels/Todo")) != 2 {
		t.Errorf("moving to a label: %s", a.text)
	}
	a = ok(t, cs, "label_messages", map[string]any{"folder": "INBOX", "uids": []uint32{a3}, "label": "Labels/Todo", "remove": true})
	if a.text != "Took the label Labels/Todo off 1 message." || len(l.uids("INBOX")) != 1 {
		t.Errorf("taking a label off: %s", a.text)
	}
	if got := l.uids("Labels/Todo"); len(got) != 1 {
		t.Fatalf("the label still shows %v", got)
	} else if raw, _ := l.raw("Labels/Todo", got[0]); !strings.Contains(raw, "lunch-2@example.org") {
		t.Error("the label was taken off the wrong message")
	}
	if a = ok(t, cs, "label_messages", map[string]any{"folder": "INBOX", "uids": []uint32{a3}, "label": "Todo", "remove": true}); !strings.Contains(a.text, "None of these") {
		t.Errorf("taking a label off a message that has none: %s", a.text)
	}
	if why := refused(t, cs, "label_messages", map[string]any{"folder": "INBOX", "uids": []uint32{a3}, "label": "Urgent"}); !strings.Contains(why, "create_folder") {
		t.Errorf("a label that is not there: %s", why)
	}

	// Deleting moves to the trash. Only there, and only when asked, is it for good.
	if why := refused(t, cs, "delete_messages", map[string]any{"folder": "INBOX", "uids": []uint32{a3}, "permanently": true}); !strings.Contains(why, "move them to the trash first") {
		t.Errorf("deleting for good from the inbox: %s", why)
	}
	a = ok(t, cs, "delete_messages", map[string]any{"folder": "INBOX", "uids": []uint32{a3}})
	if a.text != "Moved 1 message from INBOX to Trash. In Trash they have the uids: 1." || len(l.uids("INBOX")) != 0 {
		t.Errorf("deleting said: %s", a.text)
	}
	if why := refused(t, cs, "delete_messages", map[string]any{"folder": "trash", "uids": []uint32{1}}); !strings.Contains(why, "permanently") {
		t.Errorf("deleting what is in the trash: %s", why)
	}
	l.add("Trash", mailPlain)
	a = ok(t, cs, "delete_messages", map[string]any{"folder": "trash", "uids": []uint32{1}, "permanently": true})
	if a.text != "Removed 1 message in Trash for good." || fmt.Sprint(l.uids("Trash")) != "[2]" {
		t.Errorf("deleting for good: %s, trash %v", a.text, l.uids("Trash"))
	}
	l.add("Trash", mailAnswer)
	if why := refused(t, cs, "empty_folder", map[string]any{"folder": "inbox"}); !strings.Contains(why, "only the trash and spam") {
		t.Errorf("emptying the inbox: %s", why)
	}
	a = ok(t, cs, "empty_folder", map[string]any{"folder": "bin"})
	if a.text != "Removed 2 messages from Trash for good." || len(l.uids("Trash")) != 0 {
		t.Errorf("emptying the trash: %s", a.text)
	}

	// Proton only removes for good what is in the trash: spam goes through it.
	spam := l.add("Spam", mailPlain)
	l.add("Spam", mailAnswer)
	kept := l.add("Trash", mailAttached)
	if why := refused(t, cs, "delete_messages", map[string]any{"folder": "spam", "uids": []uint32{spam}, "permanently": true}); !strings.Contains(why, "move them to the trash first") {
		t.Errorf("deleting for good from spam: %s", why)
	}
	a = ok(t, cs, "empty_folder", map[string]any{"folder": "junk"})
	if a.text != "Removed 2 messages from Spam for good." || len(l.uids("Spam")) != 0 || fmt.Sprint(l.uids("Trash")) != fmt.Sprint([]uint32{kept}) {
		t.Errorf("emptying spam: %s, spam %v, trash %v", a.text, l.uids("Spam"), l.uids("Trash"))
	}
	// In Dovecot mode the trash of Proton has to hear of them first.
	l.store.dovecot = true
	l.add("Spam", mailPlain)
	a = ok(t, cs, "empty_folder", map[string]any{"folder": "spam"})
	if a.text != "Moved 1 message from Spam to Trash. They are removed for good when the trash is emptied." || len(l.uids("Spam")) != 0 || len(l.uids("Trash")) != 2 {
		t.Errorf("emptying spam in Dovecot mode: %s, spam %v, trash %v", a.text, l.uids("Spam"), l.uids("Trash"))
	}
}

func TestMCPFolders(t *testing.T) {
	l := newMailLab(t)
	cs, err := l.client(l.token)
	if err != nil {
		t.Fatal(err)
	}
	has := func(name string) bool {
		for _, f := range ok(t, cs, "list_folders", nil).data["folders"].([]any) {
			if f.(map[string]any)["name"] == name {
				return true
			}
		}
		return false
	}

	if a := ok(t, cs, "create_folder", map[string]any{"name": "Travel"}); a.text != "Made Folders/Travel." || !has("Folders/Travel") {
		t.Errorf("a new folder: %s", a.text)
	}
	if a := ok(t, cs, "create_folder", map[string]any{"name": "Travel/2027"}); a.text != "Made Folders/Travel/2027." {
		t.Errorf("a folder inside a folder: %s", a.text)
	}
	if a := ok(t, cs, "create_folder", map[string]any{"name": "Urgent", "kind": "label"}); a.text != "Made Labels/Urgent." || !has("Labels/Urgent") {
		t.Errorf("a new label: %s", a.text)
	}
	if a := ok(t, cs, "create_folder", map[string]any{"name": "labels/Later"}); a.text != "Made Labels/Later." {
		t.Errorf("a label by its full name: %s", a.text)
	}
	for _, bad := range []map[string]any{
		{"name": "travel"}, {"name": ""}, {"name": "a/b", "kind": "label"}, {"name": "x", "kind": "tag"},
	} {
		refused(t, cs, "create_folder", bad)
	}

	// The new label is there to be used right away.
	uid := l.add("INBOX", mailPlain)
	ok(t, cs, "label_messages", map[string]any{"folder": "INBOX", "uids": []uint32{uid}, "label": "Urgent"})

	if a := ok(t, cs, "rename_folder", map[string]any{"folder": "Urgent", "new_name": "Now"}); a.text != "Renamed Labels/Urgent to Labels/Now." || !has("Labels/Now") || has("Labels/Urgent") {
		t.Errorf("renaming a label: %s", a.text)
	}
	if a := ok(t, cs, "rename_folder", map[string]any{"folder": "Folders/Work", "new_name": "Folders/Job"}); a.text != "Renamed Folders/Work to Folders/Job." {
		t.Errorf("renaming a folder: %s", a.text)
	}
	for _, bad := range []map[string]any{
		{"folder": "inbox", "new_name": "Stuff"}, {"folder": "trash", "new_name": "Bin"},
		{"folder": "Job", "new_name": "Labels/Job"}, {"folder": "Job", "new_name": "Job"},
	} {
		refused(t, cs, "rename_folder", bad)
	}

	// A folder goes only when nothing is in it, and never one that every
	// mailbox has.
	ok(t, cs, "move_messages", map[string]any{"folder": "INBOX", "uids": []uint32{uid}, "to": "Job"})
	if why := refused(t, cs, "delete_folder", map[string]any{"folder": "Job"}); !strings.Contains(why, "still holds 1 message") {
		t.Errorf("removing a folder with mail in it: %s", why)
	}
	if why := refused(t, cs, "delete_folder", map[string]any{"folder": "Travel"}); !strings.Contains(why, "Folders/Travel/2027") {
		t.Errorf("removing a folder with a folder in it: %s", why)
	}
	for _, name := range []string{"inbox", "Sent", "trash", "Archive"} {
		if why := refused(t, cs, "delete_folder", map[string]any{"folder": name}); !strings.Contains(why, "part of every mailbox") {
			t.Errorf("removing %s: %s", name, why)
		}
	}
	ok(t, cs, "search_messages", map[string]any{"folder": "Folders/Travel/2027"}) // leaves it open
	if a := ok(t, cs, "delete_folder", map[string]any{"folder": "Folders/Travel/2027"}); a.text != "Removed the folder Folders/Travel/2027." || has("Folders/Travel/2027") {
		t.Errorf("removing an empty folder: %s", a.text)
	}
	// A label goes with its messages still in their folders.
	if a := ok(t, cs, "delete_folder", map[string]any{"folder": "Now"}); a.text != "Removed the label Labels/Now." || has("Labels/Now") {
		t.Errorf("removing a label: %s", a.text)
	}
	if got := l.uids("Folders/Job"); len(got) != 1 {
		t.Errorf("the labelled message went with its label: %v", got)
	}
}

func TestMCPWriting(t *testing.T) {
	l := newMailLab(t)
	lunch := l.add("INBOX", mailPlain)
	report := l.add("INBOX", mailAttached)
	cs, err := l.client(l.token)
	if err != nil {
		t.Fatal(err)
	}
	parse := func(raw string) *parsedMail {
		t.Helper()
		p, err := parseMail([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}

	// A new message.
	a := ok(t, cs, "send_message", map[string]any{
		"to": []string{"Bob Stone <bob@example.org>", "eve@example.org, fay@example.org"}, "bcc": []string{"hidden@example.org"},
		"subject": "Grüße", "body": "Hello Bob,\n\nsee you soon.\n",
	})
	if a.text != "Sent from ann@example.com to bob@example.org, eve@example.org, fay@example.org, hidden@example.org. A copy is filed in the sent folder." {
		t.Errorf("sending said: %s", a.text)
	}
	sent := l.lastSent()
	p := parse(sent.msg)
	if sent.from != labAddress || len(sent.to) != 4 || p.subject() != "Grüße" || p.body() != "Hello Bob,\n\nsee you soon." ||
		strings.Contains(sent.msg, "hidden@example.org") || p.messageID() == "" || p.Header.Get("Date") == "" {
		t.Errorf("what was sent:\n%s", sent.msg)
	}
	if got := strings.Join(formatAddresses(p.addresses("To")), ", "); got != "Bob Stone <bob@example.org>, eve@example.org, fay@example.org" {
		t.Errorf("sent to: %s", got)
	}

	for _, bad := range []map[string]any{
		{"subject": "Nobody", "body": "x"},
		{"to": []string{"not an address"}, "body": "x"},
		{"to": []string{"bob@example.org"}},
		{"to": []string{"bob@example.org"}, "body": "x", "from": "eve@example.org"},
		{"to": []string{"bob@example.org"}, "body": "x", "attachments": []map[string]any{{"filename": "a.txt"}}},
		{"to": []string{"bob@example.org"}, "body": "x", "attachments": []map[string]any{{"content": "a"}}},
		{"to": []string{"bob@example.org"}, "body": "x", "attachments": []map[string]any{{"filename": "a.bin", "content_base64": "!!"}}},
		{"to": []string{"bob@example.org"}, "body": "x", "reply_to": map[string]any{"folder": "INBOX", "uid": lunch}, "forward": map[string]any{"folder": "INBOX", "uid": lunch}},
	} {
		before := len(l.sent)
		refused(t, cs, "send_message", bad)
		if len(l.sent) != before {
			t.Errorf("%v was sent all the same", bad)
		}
	}

	// HTML goes along with text that says the same, and files are attached.
	ok(t, cs, "send_message", map[string]any{
		"to": []string{"bob@example.org"}, "from": "Ann Lee <ann@alias.example>", "subject": "Files",
		"html": "<p>The <b>numbers</b> are attached.</p>",
		"attachments": []map[string]any{
			{"filename": "notes.txt", "content": "some notes"},
			{"filename": "C:\\tmp\\data.bin", "content_base64": base64.StdEncoding.EncodeToString([]byte{0, 1, 2, 255})},
			{"from_message": map[string]any{"folder": "INBOX", "uid": report, "index": 2}},
		},
	})
	sent = l.lastSent()
	p = parse(sent.msg)
	if sent.from != "ann@alias.example" || p.Text != "The numbers are attached." || !strings.Contains(p.HTML, "<b>numbers</b>") || len(p.Parts) != 3 {
		t.Fatalf("what was sent: from %s, text %q, html %q, %d attachments", sent.from, p.Text, p.HTML, len(p.Parts))
	}
	if got := strings.Join(formatAddresses(p.addresses("From")), ""); got != "Ann Lee <ann@alias.example>" {
		t.Errorf("sent from: %s", got)
	}
	for i, want := range []mailPart{
		{Filename: "notes.txt", Type: "text/plain", Data: []byte("some notes")},
		{Filename: "data.bin", Type: "application/octet-stream", Data: []byte{0, 1, 2, 255}},
		{Filename: "report.pdf", Type: "application/pdf", Data: []byte("%PDF-1.4\n% not really a PDF\n")},
	} {
		if got := p.Parts[i]; got.Filename != want.Filename || got.Type != want.Type || string(got.Data) != string(want.Data) {
			t.Errorf("attachment %d: %s (%s) %q", i+1, got.Filename, got.Type, got.Data)
		}
	}

	// An answer goes to who wrote, from the address they wrote to, with the
	// message underneath, and files with the conversation.
	a = ok(t, cs, "send_message", map[string]any{"body": "Yes, Friday is fine.", "reply_to": map[string]any{"folder": "INBOX", "uid": lunch}})
	sent = l.lastSent()
	p = parse(sent.msg)
	if sent.from != "ann@alias.example" || fmt.Sprint(sent.to) != "[bob@example.org]" || p.subject() != "Re: Lunch on Friday" {
		t.Errorf("the answer: from %s to %v, %q", sent.from, sent.to, p.subject())
	}
	if p.Header.Get("In-Reply-To") != "<lunch-1@example.org>" || p.Header.Get("References") != "<lunch-1@example.org>" {
		t.Errorf("the answer does not name what it answers: %q %q", p.Header.Get("In-Reply-To"), p.Header.Get("References"))
	}
	if want := "Yes, Friday is fine.\n\nOn Mon, 2 Nov 2026 at 10:00 +0000, Bob Stone <bob@example.org> wrote:\n> Are you free for lunch on Friday?\n>\n> Bob"; p.body() != want {
		t.Errorf("the answer reads:\n%s", p.body())
	}
	if _, flags := l.raw("INBOX", lunch); !hasFlag(flags, imap.FlagAnswered) {
		t.Error("the message is not marked as answered")
	}
	// To everybody.
	ok(t, cs, "send_message", map[string]any{"body": "Count me in.", "reply_to": map[string]any{"folder": "INBOX", "uid": lunch, "all": true, "no_quote": true}})
	sent = l.lastSent()
	if fmt.Sprint(sent.to) != "[bob@example.org carol@example.org]" || parse(sent.msg).body() != "Count me in." {
		t.Errorf("the answer to all went to %v:\n%s", sent.to, sent.msg)
	}

	// A forward takes text and attachments along.
	ok(t, cs, "send_message", map[string]any{"to": []string{"eve@example.org"}, "body": "For you.", "forward": map[string]any{"folder": "INBOX", "uid": report}})
	sent = l.lastSent()
	p = parse(sent.msg)
	if p.subject() != "Fwd: The report" || len(p.Parts) != 2 || p.Parts[1].Filename != "report.pdf" ||
		!strings.Contains(p.body(), "For you.\n\n---------- Forwarded message ----------\nFrom: Dan <dan@example.org>") || !strings.Contains(p.body(), "Here is the report.") {
		t.Errorf("the forward:\n%s", sent.msg)
	}
	if _, flags := l.raw("INBOX", report); !hasFlag(flags, imap.FlagForwarded) {
		t.Error("the message is not marked as forwarded")
	}
	ok(t, cs, "send_message", map[string]any{"to": []string{"eve@example.org"}, "forward": map[string]any{"folder": "INBOX", "uid": report, "no_attachments": true}})
	if p = parse(l.lastSent().msg); len(p.Parts) != 0 {
		t.Errorf("a forward without attachments has %d", len(p.Parts))
	}

	// Drafts: nothing is sent, the hidden recipients are kept, and a new
	// version takes the place of the old one.
	before := len(l.sent)
	a = ok(t, cs, "save_draft", map[string]any{"to": []string{"bob@example.org"}, "bcc": []string{"hidden@example.org"}, "subject": "Plan", "body": "First try."})
	if a.text != "Saved the draft in Drafts with the uid 1. Nothing was sent." || len(l.sent) != before {
		t.Errorf("saving a draft: %s", a.text)
	}
	raw, flags := l.raw("Drafts", 1)
	if !hasFlag(flags, imap.FlagDraft) || !hasFlag(flags, imap.FlagSeen) || !strings.Contains(raw, "Bcc: <hidden@example.org>") {
		t.Errorf("the draft: %v\n%s", flags, raw)
	}
	a = ok(t, cs, "save_draft", map[string]any{"to": []string{"bob@example.org"}, "bcc": []string{"hidden@example.org"}, "subject": "Plan", "body": "Second try.", "replace_uid": 1})
	if a.text != "Saved the draft in Drafts with the uid 2. Nothing was sent. It takes the place of draft 1, which is gone." || fmt.Sprint(l.uids("Drafts")) != "[2]" {
		t.Errorf("replacing a draft: %s, drafts %v", a.text, l.uids("Drafts"))
	}
	refused(t, cs, "save_draft", map[string]any{"body": "x", "replace_uid": 1})
	// A draft can still lack what a message needs.
	ok(t, cs, "save_draft", map[string]any{"subject": "Later"})
	if why := refused(t, cs, "send_draft", map[string]any{"uid": 3}); !strings.Contains(why, "nobody to go to") {
		t.Errorf("sending a draft to nobody: %s", why)
	}

	a = ok(t, cs, "send_draft", map[string]any{"uid": 2})
	sent = l.lastSent()
	if a.text != "Sent the draft from ann@example.com to bob@example.org, hidden@example.org. A copy is filed in the sent folder." ||
		fmt.Sprint(sent.to) != "[bob@example.org hidden@example.org]" || strings.Contains(sent.msg, "hidden@example.org") ||
		!strings.Contains(sent.msg, "Second try.") || !strings.Contains(sent.msg, "Subject: Plan") {
		t.Errorf("sending the draft: %s\n%s", a.text, sent.msg)
	}
	if got := fmt.Sprint(l.uids("Drafts")); got != "[3]" {
		t.Errorf("the drafts after sending one: %s", got)
	}
	refused(t, cs, "send_draft", map[string]any{"uid": 2})
}

// --- the pieces ----------------------------------------------------------------------------

func TestFindFolder(t *testing.T) {
	list := []mailFolder{
		{Name: "INBOX", Role: "inbox"}, {Name: "Sent", Role: "sent"}, {Name: "Trash", Role: "trash"}, {Name: "Spam", Role: "spam"},
		{Name: "All Mail", Role: "all"}, {Name: "Folders/Work", Role: "folder"}, {Name: "Folders/Work/Trips", Role: "folder"},
		{Name: "Folders/Trips", Role: "folder"}, {Name: "Labels/Work", Role: "label"}, {Name: "Folders/Spam", Role: "folder"},
	}
	for name, want := range map[string]string{
		"inbox": "INBOX", "Inbox": "INBOX", " trash ": "Trash", "junk": "Spam", "bin": "Trash", "all": "All Mail", "all mail": "All Mail",
		"folders/work": "Folders/Work", "Folders/Work/": "Folders/Work", "Labels/Work": "Labels/Work", "work/trips": "",
		"Folders/Work/Trips": "Folders/Work/Trips", "spam": "Spam", "Work": "", "Trips": "", "nope": "", "": "",
	} {
		got, err := findFolder(list, name)
		if got.Name != want || (err == nil) != (want != "") {
			t.Errorf("%q found %q (%v), want %q", name, got.Name, err, want)
		}
	}
	if _, err := findFolder(list, "Work"); err == nil || !strings.Contains(err.Error(), "Folders/Work, Labels/Work") {
		t.Errorf("a name that fits two: %v", err)
	}
}

func TestUserFolderName(t *testing.T) {
	for _, c := range []struct {
		name, kind string
		proton     bool
		want       string
	}{
		{"Work", "", true, "Folders/Work"}, {" Work/2027 ", "folder", true, "Folders/Work/2027"}, {"Todo", "label", true, "Labels/Todo"},
		{"folders/Work", "label", true, "Folders/Work"}, {"LABELS/Todo", "", true, "Labels/Todo"}, {"a/b", "label", true, ""},
		{"", "", true, ""}, {"Folders/", "", true, ""}, {"x", "tag", true, ""}, {"bad\nname", "", true, ""},
		{"Work", "", false, "Work"}, {"Folders/Work", "", false, "Folders/Work"}, {"Todo", "label", false, ""},
	} {
		got, err := userFolderName(c.name, c.kind, c.proton)
		if got != c.want || (err == nil) != (c.want != "") {
			t.Errorf("%q as %q (proton %t) gives %q (%v), want %q", c.name, c.kind, c.proton, got, err, c.want)
		}
	}
}

func TestWithoutHeader(t *testing.T) {
	in := "From: a@example.org\r\nBcc: one@example.org,\r\n two@example.org\r\nbcc: three@example.org\r\nSubject: Bcc: stays\r\n\r\nBcc: this is text\r\n"
	want := "From: a@example.org\r\nSubject: Bcc: stays\r\n\r\nBcc: this is text\r\n"
	if got := string(withoutHeader([]byte(in), "Bcc")); got != want {
		t.Errorf("got %q", got)
	}
	if got := string(withoutHeader([]byte("Bcc: x\r\n"), "Bcc")); got != "" {
		t.Errorf("a message of one header: %q", got)
	}
}

func TestHTMLToText(t *testing.T) {
	for in, want := range map[string]string{
		"<p>One</p><p>Two<br>Three</p>":                                   "One\n\nTwo\nThree",
		"<div>Hi&nbsp;there &amp; all</div>":                              "Hi there & all",
		"<ul><li>a</li><li>b <b>c</b></li></ul>":                          "- a\n- b c",
		`<a href="https://example.org/x">Click</a>`:                       "Click <https://example.org/x>",
		`<a href="https://example.org/x">https://example.org/x</a>`:       "https://example.org/x",
		"<blockquote>quoted<br>text</blockquote>after":                    "> quoted\n> text\n\nafter",
		"<table><tr><td>a</td><td>b</td></tr><tr><td>c</td></tr></table>": "a b\nc",
		"<style>x{}</style><script>y()</script><title>t</title>shown":     "shown",
		`<img alt="A chart" src="cid:1">`:                                 "[A chart]",
		"plain &lt;text&gt;":                                              "plain <text>",
	} {
		if got := htmlToText(in); got != want {
			t.Errorf("%q reads as %q, want %q", in, got, want)
		}
	}
}

func TestReplyTo(t *testing.T) {
	own := []string{"ann@example.com", "ann@alias.example"}
	list := func(to, cc []string) string { return strings.Join(to, ",") + " / " + strings.Join(cc, ",") }
	for _, c := range []struct {
		headers string
		all     bool
		want    string
	}{
		{"From: bob@example.org\nTo: ann@example.com, carol@example.org\nCc: dan@example.org", false, "bob@example.org / "},
		{"From: bob@example.org\nTo: ann@example.com, carol@example.org\nCc: dan@example.org, ANN@alias.example", true, "bob@example.org,carol@example.org / dan@example.org"},
		{"From: bob@example.org\nReply-To: list@example.org\nTo: ann@example.com", true, "list@example.org / "},
		// One's own message: the answer goes where it went.
		{"From: ann@example.com\nTo: bob@example.org\nCc: carol@example.org", false, "bob@example.org / "},
		{"From: ann@example.com\nTo: bob@example.org\nCc: carol@example.org", true, "bob@example.org / carol@example.org"},
	} {
		p, err := parseMail([]byte(strings.ReplaceAll(c.headers, "\n", "\r\n") + "\r\n\r\nText\r\n"))
		if err != nil {
			t.Fatal(err)
		}
		to, cc := p.replyTo(own, c.all)
		addrs := func(l []*mail.Address) []string {
			var out []string
			for _, a := range l {
				out = append(out, a.Address)
			}
			return out
		}
		if got := list(addrs(to), addrs(cc)); got != c.want {
			t.Errorf("%q (all %t) answers to %s, want %s", c.headers, c.all, got, c.want)
		}
	}
}

// --- sending through an SMTP server like bridge's -------------------------------------------

// fakeSubmission is an SMTP server that wants TLS and a sign-in, and keeps
// what it is given.
type fakeSubmission struct {
	addr string
	mu   sync.Mutex
	auth string
	from string
	rcpt []string
	data string
}

func startFakeSubmission(t *testing.T, cert tls.Certificate, implicit bool) *fakeSubmission {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	f := &fakeSubmission{addr: ln.Addr().String()}
	conf := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(conn, conf, implicit)
		}
	}()
	return f
}

func (f *fakeSubmission) serve(conn net.Conn, conf *tls.Config, secure bool) {
	defer func() { _ = conn.Close() }()
	if secure {
		conn = tls.Server(conn, conf)
	}
	r := bufio.NewReader(conn)
	say := func(s string) { _, _ = io.WriteString(conn, s+"\r\n") }
	say("220 fake ESMTP ready")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimSpace(line)
		verb, rest, _ := strings.Cut(line, " ")
		f.mu.Lock()
		switch strings.ToUpper(verb) {
		case "EHLO":
			if secure {
				say("250-fake\r\n250 AUTH PLAIN")
			} else {
				say("250-fake\r\n250 STARTTLS")
			}
		case "STARTTLS":
			say("220 go ahead")
			conn = tls.Server(conn, conf)
			r = bufio.NewReader(conn)
			secure = true
		case "AUTH":
			if !secure {
				say("530 5.7.0 TLS first")
				break
			}
			f.auth = rest
			say("235 2.0.0 welcome")
		case "MAIL":
			f.from = rest
			say("250 ok")
		case "RCPT":
			if strings.Contains(rest, "nobody@") {
				say("550 5.1.1 no such user")
				break
			}
			f.rcpt = append(f.rcpt, rest)
			say("250 ok")
		case "DATA":
			say("354 go on")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil || l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			f.data = b.String()
			say("250 2.0.0 queued")
		case "QUIT":
			say("221 bye")
			f.mu.Unlock()
			return
		default:
			say("250 ok")
		}
		f.mu.Unlock()
	}
}

func TestSMTPSubmit(t *testing.T) {
	certPath, keyPath := testCert(t, "bridge.internal")
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	pem, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	der, err := certificateDER(pem)
	if err != nil {
		t.Fatal(err)
	}
	login := mailLogin{Login: labAddress, Password: "bridge-password"}
	msg := []byte("From: ann@example.com\r\nSubject: Hi\r\n\r\n.A line that starts with a dot.\r\n")

	for _, implicit := range []bool{false, true} {
		f := startFakeSubmission(t, cert, implicit)
		send := func(conf *tls.Config, rcpt ...string) error {
			conn, err := net.Dial("tcp", f.addr)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			return smtpSubmit(conn, implicit, conf, login, labAddress, rcpt, msg)
		}
		if err := send(pinnedTLSConfig(der), "bob@example.org", "carol@example.org"); err != nil {
			t.Fatalf("implicit TLS %t: %v", implicit, err)
		}
		f.mu.Lock()
		wantAuth := "PLAIN " + base64.StdEncoding.EncodeToString([]byte("\x00"+labAddress+"\x00bridge-password"))
		if f.auth != wantAuth || f.from != "FROM:<ann@example.com>" || fmt.Sprint(f.rcpt) != "[TO:<bob@example.org> TO:<carol@example.org>]" ||
			!strings.HasSuffix(f.data, "\r\n..A line that starts with a dot.\r\n") {
			t.Errorf("implicit TLS %t: the server got auth %q, from %q, to %v, data %q", implicit, f.auth, f.from, f.rcpt, f.data)
		}
		f.data = ""
		f.mu.Unlock()

		if err := send(pinnedTLSConfig(der), "nobody@example.org"); err == nil || !strings.Contains(err.Error(), "nobody@example.org was refused") {
			t.Errorf("implicit TLS %t: a recipient the server refuses: %v", implicit, err)
		}

		// A server with another certificate than bridge's gets nothing.
		otherPath, _ := testCert(t, "somebody.else")
		otherPEM, _ := os.ReadFile(otherPath)
		otherDER, _ := certificateDER(otherPEM)
		var failed *tlsFailure
		if err := send(pinnedTLSConfig(otherDER), "bob@example.org"); !errors.As(err, &failed) {
			t.Errorf("implicit TLS %t: a server with the wrong certificate: %v", implicit, err)
		}
		f.mu.Lock()
		if f.data != "" {
			t.Errorf("implicit TLS %t: the message went to a server with the wrong certificate", implicit)
		}
		f.mu.Unlock()
	}
}

// --- the web UI's part ---------------------------------------------------------------------

func TestWebMCPSettings(t *testing.T) {
	w := newWebTest(t, Config{})
	body := func(res *http.Response) map[string]any {
		t.Helper()
		var out map[string]any
		if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	rpc := func(token string) int {
		res := w.do("POST", "/mcp", `{"jsonrpc":"2.0","id":1,"method":"ping"}`,
			"Content-Type", "application/json", "Accept", "application/json, text/event-stream", "Authorization", "Bearer "+token)
		return res.StatusCode
	}

	// Nothing of it without signing in to the web UI.
	if res := w.do("POST", "/api/mcp", `{"enabled":true}`); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("switching on without signing in: %d", res.StatusCode)
	}
	if rpc("anything") != http.StatusNotFound {
		t.Error("the endpoint is there before it is switched on")
	}
	w.signIn("/api/session")

	state := body(w.do("GET", "/api/state", ""))["mcp"].(map[string]any)
	if state["enabled"] != false || state["hasToken"] != false || state["change"] != true || state["send"] != true || state["delete"] != false {
		t.Errorf("before anything was set: %v", state)
	}

	// Switching on shows a token, once.
	res := body(w.do("POST", "/api/mcp", `{"enabled":true,"change":true,"send":false,"delete":false}`))
	token, _ := res["token"].(string)
	if !strings.HasPrefix(token, mcpTokenPrefix) {
		t.Fatalf("switching on gave %v", res)
	}
	state = body(w.do("GET", "/api/state", ""))["mcp"].(map[string]any)
	if state["enabled"] != true || state["hasToken"] != true || state["send"] != false || state["tokenFixed"] != false {
		t.Errorf("after switching on: %v", state)
	}
	if strings.Contains(fmt.Sprint(state), token) {
		t.Error("the state shows the token")
	}
	if res := body(w.do("POST", "/api/mcp", `{"enabled":true,"change":true,"send":true,"delete":false}`)); res["token"] != "" {
		t.Errorf("changing a switch gave a token again: %v", res)
	}
	if rpc(token) != http.StatusOK || rpc("mb_other") != http.StatusUnauthorized {
		t.Error("the token from the web UI does not open the endpoint, or another one does")
	}
	// The password of the web UI is not a key to the mail tools, and the
	// token is not a key to the web UI.
	if rpc("correct horse battery") != http.StatusUnauthorized {
		t.Error("the web UI password opens the MCP endpoint")
	}
	w.cookie = nil
	if res := w.do("GET", "/api/state", "", "Authorization", "Bearer "+token); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("the MCP token opens the web UI: %d", res.StatusCode)
	}
	if res := w.do("POST", "/api/mcp/token", ""); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("a new token without signing in: %d", res.StatusCode)
	}
	w.signIn("/api/session")
	fresh, _ := body(w.do("POST", "/api/mcp/token", ""))["token"].(string)
	if fresh == "" || fresh == token || rpc(token) != http.StatusUnauthorized || rpc(fresh) != http.StatusOK {
		t.Error("a new token did not take the place of the old one")
	}
}

// Behind a reverse proxy with a sub-path, the endpoint is under that path.
func TestWebMCPUnderSubPath(t *testing.T) {
	w := newWebTest(t, Config{})
	w.signIn("/api/session")
	if res := w.do("POST", "/api/addresses", `{"public":{"url":"https://home.example/mailbridge"}}`); res.StatusCode != http.StatusOK {
		t.Fatalf("setting the public address: %d", res.StatusCode)
	}
	res := w.do("POST", "/api/mcp", `{"enabled":true,"change":true,"send":true,"delete":false}`)
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	token, _ := out["token"].(string)
	for _, target := range []string{"/mcp", "/mailbridge/mcp"} {
		// What a proxy on the same machine sends: a loopback address with
		// the public name.
		req := httptest.NewRequest("POST", target, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		req.Host = "home.example"
		req.RemoteAddr = "127.0.0.1:40000"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		w.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("%s answered %d: %s", target, rec.Code, rec.Body)
		}
	}
}
