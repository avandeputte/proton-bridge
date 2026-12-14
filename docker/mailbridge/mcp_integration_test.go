package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// The tests in mcp_test.go run against an IMAP server made for tests. These
// run the same tools against real mail servers, over the connections that
// the container makes: STARTTLS with a pinned certificate, as to bridge, and
// Dovecot's own port inside the container, as in Dovecot mode.

// farMail stands in for bridge: an IMAP server with STARTTLS and an SMTP
// server next to it that presents the same certificate.
type farMail struct {
	*farServer
	smtp string
}

func (f farMail) MailLogins() []mailLogin {
	return []mailLogin{{Login: f.user, Password: f.pass, Addresses: []string{f.user}, Ready: true}}
}
func (f farMail) SMTPEndpoint() (string, bool) { return f.smtp, false }

func needDovecot(t *testing.T) (work string, ctx context.Context, wg *sync.WaitGroup) {
	t.Helper()
	for _, bin := range []string{dovecotBin, doveadmBin, dovecotIMAP} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s is not installed", bin)
		}
	}
	if os.Getuid() == 0 {
		t.Skip("Dovecot does not serve mail as root")
	}
	// Short paths: Dovecot's sockets live below them.
	work, err := os.MkdirTemp("", "mct")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(work) })
	ctx, cancel := context.WithCancel(context.Background())
	wg = &sync.WaitGroup{}
	t.Cleanup(func() {
		cancel()
		wg.Wait()
	})
	return work, ctx, wg
}

func waitForPort(t *testing.T, addr string) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			_ = c.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("nothing is listening on %s", addr)
		}
	}
}

// TestMCPOverSTARTTLS works on a mail server the way the container works on
// bridge. Set MAILBRIDGE_TEST_FAR_ADDR, _USER, _PASS and _CERT to use another
// IMAP server with STARTTLS than a Dovecot of its own, such as Gluon, the
// IMAP engine inside bridge.
func TestMCPOverSTARTTLS(t *testing.T) {
	var far *farServer
	var sent *fakeSubmission
	if addr := os.Getenv("MAILBRIDGE_TEST_FAR_ADDR"); addr != "" {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := os.ReadFile(os.Getenv("MAILBRIDGE_TEST_FAR_CERT"))
		if err != nil {
			t.Fatal(err)
		}
		far = &farServer{host: host, user: os.Getenv("MAILBRIDGE_TEST_FAR_USER"), pass: os.Getenv("MAILBRIDGE_TEST_FAR_PASS"), cert: cert}
		far.port, _ = strconv.Atoi(port)
	} else {
		work, ctx, wg := needDovecot(t)
		far = startFarDovecot(t, ctx, wg, filepath.Join(work, "far"))
		// The SMTP server shows the certificate the IMAP server shows, as
		// bridge's two servers do.
		certPath, keyPath, err := ensureSelfSigned(Config{DataDir: filepath.Join(work, "far")})
		if err != nil {
			t.Fatal(err)
		}
		cert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			t.Fatal(err)
		}
		sent = startFakeSubmission(t, cert, false)
	}
	waitForPort(t, far.addr())

	l := &mailLab{t: t}
	backend := farMail{farServer: far}
	if sent != nil {
		backend.smtp = sent.addr
	}
	l.store = newMailStore(Config{}, backend)
	if sent == nil {
		l.store.submit = l.keep
	}
	l.serve()
	mailFlow(t, l, far.user, sent)
}

// TestMCPInDovecotMode works on the Dovecot of Dovecot mode, over the
// connection the container makes to it.
func TestMCPInDovecotMode(t *testing.T) {
	work, ctx, wg := needDovecot(t)
	cfg := Config{DataDir: filepath.Join(work, "data"), MailDir: filepath.Join(work, "mail"), DovecotMode: true}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	certs, err := NewCertStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	dovecot := NewDovecot(cfg, certs)
	if err := dovecot.Prepare(); err != nil {
		t.Fatal(err)
	}
	const user, pass = "jane@example.com", "bridge-password"
	if err := dovecot.WritePasswd([]MailAccount{{Login: user, Password: pass, Ready: true}}); err != nil {
		t.Fatal(err)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		dovecot.Run(ctx)
	}()
	waitForPort(t, dovecotIMAPSAddr)

	l := &mailLab{t: t}
	// In Dovecot mode only sending goes to bridge.
	l.store = newMailStore(cfg, farMail{farServer: &farServer{user: user, pass: pass}})
	l.store.submit = l.keep
	l.serve()
	mailFlow(t, l, user, nil)
}

// keep stands in for sending where there is no SMTP server to send to.
func (l *mailLab) keep(_ context.Context, _ mailLogin, from string, rcpt []string, msg []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sent = append(l.sent, sentMail{from: from, to: rcpt, msg: string(msg)})
	return nil
}

// mailFlow does what somebody does with their mail in a day, through the
// MCP server, and checks each step in the mailbox itself.
func mailFlow(t *testing.T, l *mailLab, address string, smtp *fakeSubmission) {
	// The folders every Proton mailbox has. A server may have some already.
	err := l.store.session(context.Background(), l.store.logins()[0], func(mc *mailConn) error {
		for _, name := range []string{"Drafts", "Sent", "Trash", "Spam", "Archive", "Folders/Work", "Labels/Todo"} {
			if err := mc.c.Create(name, nil).Wait(); err != nil {
				t.Logf("making %s: %v", name, err)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	to := func(raw string) string {
		return strings.NewReplacer("ann@alias.example", address, "ann@example.com", address).Replace(raw)
	}
	lunch := l.add("INBOX", to(mailPlain))
	l.add("Archive", to(mailAnswer), imap.FlagSeen)
	news := l.add("INBOX", to(mailHTML), imap.FlagSeen, imap.FlagFlagged)
	report := l.add("INBOX", to(mailAttached))

	cs, err := l.client(l.token)
	if err != nil {
		t.Fatal(err)
	}
	flagged := func(folder string, uid uint32, flag imap.Flag) bool {
		_, flags := l.raw(folder, uid)
		return hasFlag(flags, flag)
	}
	only := func(folder string) uint32 {
		t.Helper()
		uids := l.uids(folder)
		if len(uids) != 1 {
			t.Fatalf("%s holds %v, not one message", folder, uids)
		}
		return uids[0]
	}

	// --- looking --------------------------------------------------------------
	roles := map[string]string{}
	for _, f := range ok(t, cs, "list_folders", nil).data["folders"].([]any) {
		f := f.(map[string]any)
		role, _ := f["role"].(string)
		roles[f["name"].(string)] = role
		if f["name"] == "INBOX" && (f["messages"] != 3.0 || f["unread"] != 2.0) {
			t.Errorf("the inbox counts: %v", f)
		}
	}
	for name, role := range map[string]string{"INBOX": "inbox", "Drafts": "drafts", "Sent": "sent", "Trash": "trash", "Spam": "spam",
		"Archive": "archive", "Folders/Work": "folder", "Labels/Todo": "label"} {
		if roles[name] != role {
			t.Errorf("%s has the role %q, want %q (folders: %v)", name, roles[name], role, roles)
		}
	}

	for _, c := range []struct {
		args map[string]any
		want string
	}{
		{nil, "The report | Offre spéciale | Lunch on Friday"},
		{map[string]any{"from": "bob"}, "Lunch on Friday"},
		{map[string]any{"to": "carol"}, "Lunch on Friday"},
		{map[string]any{"subject": "report"}, "The report"},
		{map[string]any{"text": "lunch on friday?"}, "Lunch on Friday"},
		{map[string]any{"body": "Shoes"}, "Offre spéciale"},
		{map[string]any{"unread": true}, "The report | Lunch on Friday"},
		{map[string]any{"starred": true}, "Offre spéciale"},
		{map[string]any{"since": "2026-11-03"}, "The report | Offre spéciale"},
		{map[string]any{"before": "2026-11-03"}, "Lunch on Friday"},
		{map[string]any{"folder": "archive"}, "Re: Lunch on Friday"},
		{map[string]any{"all_folders": true, "subject": "lunch"}, "Re: Lunch on Friday | Lunch on Friday"},
		{map[string]any{"limit": 1, "offset": 1}, "Offre spéciale"},
	} {
		if got := strings.Join(subjects(ok(t, cs, "search_messages", c.args)), " | "); got != c.want {
			t.Errorf("search %v found %q, want %q", c.args, got, c.want)
		}
	}
	first := ok(t, cs, "search_messages", nil).data["messages"].([]any)[0].(map[string]any)
	if first["attachments"] != 2.0 || first["from"] != "Dan <dan@example.org>" || first["unread"] != true {
		t.Errorf("summary of the report: %v", first)
	}

	a := ok(t, cs, "get_message", map[string]any{"folder": "inbox", "uid": lunch})
	for _, want := range []string{"From: Bob Stone <bob@example.org>", "Subject: Lunch on Friday", "Marked: unread", "Are you free for lunch on Friday?\n\nBob"} {
		if !strings.Contains(a.text, want) {
			t.Errorf("the message lacks %q:\n%s", want, a.text)
		}
	}
	if flagged("INBOX", lunch, imap.FlagSeen) {
		t.Error("reading marked the message as read")
	}
	a = ok(t, cs, "get_message", map[string]any{"folder": "INBOX", "uid": news})
	for _, want := range []string{"Subject: Offre spéciale", "Marked: read, starred", "Soldes d'été", "- Shoes\n- Hats"} {
		if !strings.Contains(a.text, want) {
			t.Errorf("the HTML message lacks %q:\n%s", want, a.text)
		}
	}
	a = ok(t, cs, "get_attachment", map[string]any{"folder": "INBOX", "uid": report, "index": 2})
	if file, _ := a.parts[len(a.parts)-1].(*mcp.EmbeddedResource); file == nil || !strings.HasPrefix(string(file.Resource.Blob), "%PDF-1.4") {
		t.Errorf("the PDF did not come as a file: %+v", a.parts)
	}
	l.add("Spam", strings.NewReplacer("lunch-2@", "other-2@", "lunch-1@", "other-1@").Replace(mailAnswer))
	for _, from := range []map[string]any{{"folder": "INBOX", "uid": lunch}, {"folder": "Archive", "uid": only("Archive")}} {
		if got := strings.Join(subjects(ok(t, cs, "get_thread", from)), " | "); got != "Lunch on Friday | Re: Lunch on Friday" {
			t.Errorf("the conversation of %v: %s", from, got)
		}
	}

	// --- filing ---------------------------------------------------------------
	ok(t, cs, "mark_messages", map[string]any{"folder": "inbox", "uids": []uint32{lunch}, "read": true, "starred": true})
	if !flagged("INBOX", lunch, imap.FlagSeen) || !flagged("INBOX", lunch, imap.FlagFlagged) || flagged("INBOX", report, imap.FlagSeen) {
		t.Error("marking did not mark the right message")
	}
	ok(t, cs, "mark_messages", map[string]any{"folder": "inbox", "uids": []uint32{lunch}, "starred": false})
	if flagged("INBOX", lunch, imap.FlagFlagged) || !flagged("INBOX", lunch, imap.FlagSeen) {
		t.Error("taking the star off took the wrong mark off")
	}

	a = ok(t, cs, "move_messages", map[string]any{"folder": "INBOX", "uids": []uint32{news}, "to": "Work"})
	moved := only("Folders/Work")
	if want := fmt.Sprintf("Moved 1 message from INBOX to Folders/Work. In Folders/Work they have the uids: %d.", moved); a.text != want {
		t.Errorf("moving said %q, want %q", a.text, want)
	}
	if raw, _ := l.raw("Folders/Work", moved); !strings.Contains(raw, "news-1@shop.example") || len(l.uids("INBOX")) != 2 {
		t.Error("the wrong message moved, or it is still in the inbox")
	}

	ok(t, cs, "label_messages", map[string]any{"folder": "INBOX", "uids": []uint32{lunch, report}, "label": "todo"})
	if len(l.uids("Labels/Todo")) != 2 || len(l.uids("INBOX")) != 2 {
		t.Errorf("after labelling: label %v, inbox %v", l.uids("Labels/Todo"), l.uids("INBOX"))
	}
	a = ok(t, cs, "label_messages", map[string]any{"folder": "INBOX", "uids": []uint32{report}, "label": "Todo", "remove": true})
	if raw, _ := l.raw("Labels/Todo", only("Labels/Todo")); a.text != "Took the label Labels/Todo off 1 message." || !strings.Contains(raw, "lunch-1@example.org") || len(l.uids("INBOX")) != 2 {
		t.Errorf("taking a label off: %s", a.text)
	}

	a = ok(t, cs, "delete_messages", map[string]any{"folder": "INBOX", "uids": []uint32{report}})
	binned := only("Trash")
	if want := fmt.Sprintf("Moved 1 message from INBOX to Trash. In Trash they have the uids: %d.", binned); a.text != want {
		t.Errorf("deleting said %q, want %q", a.text, want)
	}
	refused(t, cs, "delete_messages", map[string]any{"folder": "INBOX", "uids": []uint32{lunch}, "permanently": true})
	l.add("Trash", to(mailAnswer))
	ok(t, cs, "delete_messages", map[string]any{"folder": "trash", "uids": []uint32{binned}, "permanently": true})
	if raw, _ := l.raw("Trash", only("Trash")); !strings.Contains(raw, "lunch-2@example.org") {
		t.Error("the wrong message was removed for good")
	}
	l.add("Trash", to(mailPlain))
	if a = ok(t, cs, "empty_folder", map[string]any{"folder": "trash"}); a.text != "Removed 2 messages from Trash for good." || len(l.uids("Trash")) != 0 {
		t.Errorf("emptying the trash: %s, left %v", a.text, l.uids("Trash"))
	}

	// What is in spam goes through the trash, which is where Proton removes
	// for good. In Dovecot mode it waits there for the sync.
	a = ok(t, cs, "empty_folder", map[string]any{"folder": "spam"})
	if left := len(l.uids("Trash")); len(l.uids("Spam")) != 0 || (left == 1) != l.store.dovecot {
		t.Errorf("emptying spam: %s, spam %v, trash %v", a.text, l.uids("Spam"), l.uids("Trash"))
	}
	ok(t, cs, "empty_folder", map[string]any{"folder": "trash"})

	// --- folders --------------------------------------------------------------
	exists := func(name string) bool {
		for _, f := range ok(t, cs, "list_folders", nil).data["folders"].([]any) {
			if f.(map[string]any)["name"] == name {
				return true
			}
		}
		return false
	}
	ok(t, cs, "create_folder", map[string]any{"name": "Travel"})
	ok(t, cs, "create_folder", map[string]any{"name": "Urgent", "kind": "label"})
	if !exists("Folders/Travel") || !exists("Labels/Urgent") {
		t.Error("the new folder and label are not there")
	}
	ok(t, cs, "label_messages", map[string]any{"folder": "INBOX", "uids": []uint32{lunch}, "label": "Urgent"})
	ok(t, cs, "rename_folder", map[string]any{"folder": "Travel", "new_name": "Trips"})
	ok(t, cs, "rename_folder", map[string]any{"folder": "Urgent", "new_name": "Now"})
	if !exists("Folders/Trips") || exists("Folders/Travel") || !exists("Labels/Now") || len(l.uids("Labels/Now")) != 1 {
		t.Error("renaming lost a folder, a label or what was in it")
	}
	if why := refused(t, cs, "delete_folder", map[string]any{"folder": "Work"}); !strings.Contains(why, "still holds 1 message") {
		t.Errorf("removing a folder with mail in it: %s", why)
	}
	ok(t, cs, "search_messages", map[string]any{"folder": "Trips"}) // leaves it open
	ok(t, cs, "delete_folder", map[string]any{"folder": "Trips"})
	if exists("Folders/Trips") || !exists("Folders/Work") {
		t.Error("the empty folder is still there, or the other one went")
	}
	if l.store.dovecot {
		// The sync keeps a mailbox that holds mail, so a label goes when it is empty.
		refused(t, cs, "delete_folder", map[string]any{"folder": "Now"})
		ok(t, cs, "label_messages", map[string]any{"folder": "INBOX", "uids": []uint32{lunch}, "label": "Now", "remove": true})
	}
	ok(t, cs, "delete_folder", map[string]any{"folder": "Now"})
	if exists("Labels/Now") || len(l.uids("INBOX")) != 1 {
		t.Error("removing a label went wrong")
	}

	// --- writing --------------------------------------------------------------
	last := func() sentMail {
		t.Helper()
		if smtp == nil {
			return l.lastSent()
		}
		smtp.mu.Lock()
		defer smtp.mu.Unlock()
		s := sentMail{from: smtp.from, to: smtp.rcpt, msg: smtp.data}
		smtp.rcpt, smtp.data = nil, ""
		if s.msg == "" {
			t.Fatal("nothing reached the SMTP server")
		}
		return s
	}
	a = ok(t, cs, "save_draft", map[string]any{"to": []string{"bob@example.org"}, "bcc": []string{"hidden@example.org"}, "subject": "Plan", "body": "First try."})
	draft := only("Drafts")
	if raw, _ := l.raw("Drafts", draft); !strings.Contains(a.text, fmt.Sprintf("with the uid %d.", draft)) || !flagged("Drafts", draft, imap.FlagDraft) || !strings.Contains(raw, "First try.") {
		t.Errorf("saving a draft: %s", a.text)
	}
	ok(t, cs, "save_draft", map[string]any{"to": []string{"bob@example.org"}, "bcc": []string{"hidden@example.org"}, "subject": "Plan", "body": "Second try.", "replace_uid": draft})
	draft = only("Drafts")
	if raw, _ := l.raw("Drafts", draft); !strings.Contains(raw, "Second try.") {
		t.Error("the new draft did not take the place of the old one")
	}
	ok(t, cs, "send_draft", map[string]any{"uid": draft})
	sent := last()
	if !strings.Contains(sent.from, address) || len(sent.to) != 2 || strings.Contains(sent.msg, "hidden@example.org") || !strings.Contains(sent.msg, "Second try.") {
		t.Errorf("the draft was sent from %s to %v:\n%s", sent.from, sent.to, sent.msg)
	}
	if got := l.uids("Drafts"); len(got) != 0 {
		t.Errorf("the draft stayed in the drafts after it was sent: %v", got)
	}

	ok(t, cs, "send_message", map[string]any{"body": "Yes, Friday is fine.", "reply_to": map[string]any{"folder": "INBOX", "uid": lunch}})
	sent = last()
	p, err := parseMail([]byte(sent.msg))
	if err != nil {
		t.Fatal(err)
	}
	if len(sent.to) != 1 || !strings.Contains(sent.to[0], "bob@example.org") || p.subject() != "Re: Lunch on Friday" ||
		p.Header.Get("In-Reply-To") != "<lunch-1@example.org>" || !strings.Contains(p.body(), "> Are you free for lunch on Friday?") {
		t.Errorf("the answer went to %v:\n%s", sent.to, sent.msg)
	}
	if !flagged("INBOX", lunch, imap.FlagAnswered) {
		t.Error("the message is not marked as answered")
	}

	fwd := l.add("INBOX", to(mailAttached))
	ok(t, cs, "send_message", map[string]any{"to": []string{"eve@example.org"}, "body": "For you.", "forward": map[string]any{"folder": "INBOX", "uid": fwd}})
	sent = last()
	if p, err = parseMail([]byte(sent.msg)); err != nil || p.subject() != "Fwd: The report" || len(p.Parts) != 2 || string(p.Parts[1].Data) != "%PDF-1.4\n% not really a PDF\n" {
		t.Errorf("the forward (%v):\n%s", err, sent.msg)
	}
	if !flagged("INBOX", fwd, imap.FlagForwarded) {
		// Not every server keeps marks of its own, and nothing depends on this one.
		t.Log("this server does not keep the forwarded mark")
	}

	// --- a mailing list, from its arrival to its end ----------------------------
	a = ok(t, cs, "list_new_messages", nil)
	checkpoint, _ := a.data["checkpoint"].(string)
	if checkpoint == "" || len(a.data["messages"].([]any)) != 0 {
		t.Fatalf("a first look for new mail: %v", a.data)
	}
	const digest = "Digest <digest@lists.example>"
	now := time.Now()
	inbox, work := len(l.uids("INBOX")), len(l.uids("Folders/Work"))
	for i := range 4 {
		l.add("INBOX", note(digest, address, fmt.Sprintf("Digest %d", i+1), now.Add(time.Duration(i-40)*time.Minute), "List-Unsubscribe: <mailto:leave@lists.example?subject=leave>"))
	}
	l.add("Folders/Work", note(digest, address, "Digest for work", now.Add(-50*time.Minute)))
	l.add("Sent", note(address, "Carol Reed <carol@example.org>", "Plans", now.Add(-time.Hour)), imap.FlagSeen)

	a = ok(t, cs, "list_new_messages", map[string]any{"after": checkpoint})
	if got := strings.Join(subjects(a), " | "); got != "Digest 1 | Digest 2 | Digest 3 | Digest 4" {
		t.Errorf("what arrived since the checkpoint: %s", got)
	}
	if a = ok(t, cs, "list_new_messages", map[string]any{"after": a.data["checkpoint"]}); len(a.data["messages"].([]any)) != 0 {
		t.Errorf("after the new checkpoint: %v", a.data)
	}
	a = ok(t, cs, "list_new_messages", map[string]any{"minutes": 39})
	if got := strings.Join(subjects(a), " | "); got != "Digest 3 | Digest 4" {
		t.Errorf("what arrived in the last 39 minutes: %s", got)
	}

	a = ok(t, cs, "list_top_senders", map[string]any{"all_folders": true, "since": now.Add(-48 * time.Hour).Format("2006-01-02")})
	top, _ := a.data["senders"].([]any)
	if len(top) == 0 {
		t.Fatalf("nobody sent mail lately: %v", a.data)
	}
	if first := top[0].(map[string]any); first["sender"] != "digest@lists.example" || first["name"] != "Digest" || first["messages"] != 5.0 ||
		first["unread"] != 5.0 || first["unsubscribe"] != true || first["newest"].(map[string]any)["subject"] != "Digest 4" {
		t.Errorf("the sender with the most mail: %v", first)
	}
	a = ok(t, cs, "find_addresses", map[string]any{"query": "carol"})
	if found, _ := a.data["addresses"].([]any); len(found) == 0 || found[0].(map[string]any)["address"] != "carol@example.org" || found[0].(map[string]any)["sent"] != 1.0 {
		t.Errorf("looking for carol: %v", a.data)
	}

	everything := map[string]any{"from": "digest", "all_folders": true}
	with := func(base map[string]any, more map[string]any) map[string]any {
		out := map[string]any{}
		for _, m := range []map[string]any{base, more} {
			for k, v := range m {
				out[k] = v
			}
		}
		return out
	}
	a = ok(t, cs, "bulk_update_messages", with(everything, map[string]any{"action": "trash", "dry_run": true}))
	if !strings.Contains(a.text, "5 messages match in all folders (INBOX 4, Folders/Work 1)") || !strings.Contains(a.text, "Digest 4") || len(l.uids("INBOX")) != inbox+4 {
		t.Errorf("a dry run: %s", a.text)
	}
	if a = ok(t, cs, "bulk_update_messages", with(everything, map[string]any{"action": "mark_read"})); a.text != "Marked 5 messages as read (INBOX 4, Folders/Work 1)." {
		t.Errorf("marking all of it as read: %s", a.text)
	}
	if a = ok(t, cs, "bulk_update_messages", with(everything, map[string]any{"action": "mark_read"})); !strings.Contains(a.text, "nothing was changed") {
		t.Errorf("marking all of it as read again: %s", a.text)
	}
	labelled := len(l.uids("Labels/Todo"))
	a = ok(t, cs, "bulk_update_messages", map[string]any{"from": "digest", "action": "add_label", "label": "Todo"})
	if a.text != "Added the label Labels/Todo to 4 messages." || len(l.uids("Labels/Todo")) != labelled+4 {
		t.Errorf("labelling the digests: %s", a.text)
	}
	a = ok(t, cs, "bulk_update_messages", map[string]any{"from": "digest", "action": "remove_label", "label": "Todo"})
	if a.text != "Took the label Labels/Todo off 4 messages." || len(l.uids("Labels/Todo")) != labelled || len(l.uids("INBOX")) != inbox+4 {
		t.Errorf("taking the label off the digests: %s", a.text)
	}

	newest := uint32(top[0].(map[string]any)["newest"].(map[string]any)["uid"].(float64))
	a = ok(t, cs, "unsubscribe", map[string]any{"folder": "INBOX", "uid": newest})
	sent = last()
	if len(sent.to) != 1 || !strings.Contains(sent.to[0], "leave@lists.example") || !strings.Contains(sent.from, address) || !strings.Contains(sent.msg, "Subject: leave") {
		t.Errorf("unsubscribing said %q and sent from %s to %v:\n%s", a.text, sent.from, sent.to, sent.msg)
	}

	archived := len(l.uids("Archive"))
	a = ok(t, cs, "bulk_update_messages", with(everything, map[string]any{"action": "move", "destination": "archive"}))
	if a.text != "Moved 5 messages to Archive (INBOX 4, Folders/Work 1)." || len(l.uids("INBOX")) != inbox || len(l.uids("Folders/Work")) != work || len(l.uids("Archive")) != archived+5 {
		t.Errorf("archiving all of it: %s", a.text)
	}
	a = ok(t, cs, "bulk_update_messages", map[string]any{"from": "digest", "folder": "archive", "before": now.Add(48 * time.Hour).Format("2006-01-02"), "action": "trash"})
	if a.text != "Moved 5 messages to Trash." || len(l.uids("Archive")) != archived || len(l.uids("Trash")) != 5 {
		t.Errorf("binning all of it: %s", a.text)
	}

	// --- an invitation -----------------------------------------------------------
	invite := l.add("INBOX", invitation("REQUEST", address, ""))
	a = ok(t, cs, "get_invitation", map[string]any{"folder": "INBOX", "uid": invite})
	if !strings.Contains(a.text, "What: Planning, part two") || !strings.Contains(a.text, "This mailbox is invited as "+address) {
		t.Errorf("the invitation:\n%s", a.text)
	}
	ok(t, cs, "respond_to_invitation", map[string]any{"folder": "INBOX", "uid": invite, "response": "tentative"})
	sent = last()
	if p, err = parseMail([]byte(sent.msg)); err != nil || len(p.Parts) != 1 || len(sent.to) != 1 || !strings.Contains(sent.to[0], "dan@example.org") ||
		!strings.Contains(strings.ReplaceAll(string(p.Parts[0].Data), "\r\n ", ""), "PARTSTAT=TENTATIVE") {
		t.Errorf("the answer to the invitation (%v) went to %v:\n%s", err, sent.to, sent.msg)
	}
	if !flagged("INBOX", invite, imap.FlagAnswered) {
		t.Error("the invitation is not marked as answered")
	}

	if l.store.dovecot {
		a = ok(t, cs, "get_sync_status", nil)
		if boxes, _ := a.data["mailboxes"].([]any); len(boxes) != 1 || boxes[0].(map[string]any)["account"] != address {
			t.Errorf("the state of the copy: %v", a.data)
		}
	}
}
