package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/smtp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
)

// The MCP server works on mail the way a mail client does: over IMAP with
// the server that mail clients are sent to (bridge, or Dovecot in Dovecot
// mode), and over SMTP with bridge. That keeps one code path for mail and
// puts everything the tools do under the same rules as a mail client,
// including the guard on deletions in Dovecot mode.

const (
	// mailOpTimeout bounds one tool call. It stays under the write timeout
	// of the web server, so a call that takes too long still gets an answer.
	mailOpTimeout = 50 * time.Second
	// mailIdleTimeout is how long a session with the mail server is kept
	// for the next call.
	mailIdleTimeout = 5 * time.Minute
)

// mailLogin is one mailbox as bridge serves it: a whole account, or one
// address of an account in split mode.
type mailLogin struct {
	Login     string   // user name for IMAP and SMTP
	Password  string   // bridge password
	Addresses []string // addresses mail can be sent from
	Ready     bool     // false while bridge still fetches the mailbox
}

// MailLogins lists the mailboxes of the accounts that are signed in.
func (b *Bridge) MailLogins() []mailLogin {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.status != "running" {
		return nil
	}
	var out []mailLogin
	for _, u := range b.users {
		if u.State != "connected" || len(u.Addresses) == 0 {
			continue
		}
		ready := !b.sync[u.ID].syncing
		if u.SplitMode {
			for _, a := range u.Addresses {
				out = append(out, mailLogin{Login: a, Password: u.Password, Addresses: []string{a}, Ready: ready})
			}
			continue
		}
		out = append(out, mailLogin{Login: u.Addresses[0], Password: u.Password,
			Addresses: append([]string(nil), u.Addresses...), Ready: ready})
	}
	return out
}

// bridgeCert is the certificate bridge presents on its own ports. Sessions
// with bridge are pinned to it.
type bridgeCert struct {
	export func() ([]byte, error)

	mu  sync.Mutex
	der []byte
}

func (c *bridgeCert) tlsConfig() (*tls.Config, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.der == nil {
		data, err := c.export()
		if err != nil {
			return nil, fmt.Errorf("cannot read bridge's certificate: %w", err)
		}
		der, err := certificateDER(data)
		if err != nil {
			return nil, err
		}
		c.der = der
	}
	return pinnedTLSConfig(c.der), nil
}

// forget makes the next session read the certificate again, in case bridge
// made itself a new one.
func (c *bridgeCert) forget() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.der = nil
}

// mailStore holds the sessions with the mail server, one for each mailbox.
type mailStore struct {
	logins func() []mailLogin
	// connect opens a session that is ready to sign in. The connection is
	// returned as well, to set deadlines on.
	connect func(ctx context.Context) (*imapclient.Client, net.Conn, error)
	// submit hands a message to bridge for sending.
	submit func(ctx context.Context, login mailLogin, from string, rcpt []string, msg []byte) error
	// oneClick sends the request by which a mailing list is left without
	// opening a page. It returns the status of the answer and where the
	// answer points, if anywhere.
	oneClick func(ctx context.Context, link string) (int, string, error)
	// dovecot says that mail is read from the Dovecot copy, which reaches
	// Proton with the next run of the sync.
	dovecot bool
	// syncStatus says how far that copy is, for each mailbox.
	syncStatus func() map[string]SyncStatus

	mu    sync.Mutex
	conns map[string]*mailConn
}

// mailBackend is what the mail store needs of bridge.
type mailBackend interface {
	MailLogins() []mailLogin
	IMAPEndpoint() (host string, port int, implicit bool)
	SMTPEndpoint() (addr string, implicit bool)
	TLSCertificate() ([]byte, error)
}

// newMailStore reaches mail inside the container.
func newMailStore(cfg Config, bridge mailBackend) *mailStore {
	cert := &bridgeCert{export: bridge.TLSCertificate}
	dialer := &net.Dialer{Timeout: 5 * time.Second}

	s := &mailStore{logins: bridge.MailLogins, dovecot: cfg.DovecotMode, conns: map[string]*mailConn{}}

	s.connect = func(ctx context.Context) (*imapclient.Client, net.Conn, error) {
		host, port, implicit := bridge.IMAPEndpoint()
		conf, err := cert.tlsConfig()
		if err != nil {
			return nil, nil, err
		}
		conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, fmt.Sprint(port)))
		if err != nil {
			return nil, nil, err
		}
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		if implicit {
			tc := tls.Client(conn, conf)
			if err := tc.HandshakeContext(ctx); err != nil {
				cert.forget()
				_ = conn.Close()
				return nil, nil, err
			}
			return imapclient.New(tc, nil), conn, nil
		}
		c, err := imapclient.NewStartTLS(conn, &imapclient.Options{TLSConfig: conf})
		if err != nil {
			cert.forget()
			return nil, nil, err
		}
		return c, conn, nil
	}
	if cfg.DovecotMode {
		s.connect = func(ctx context.Context) (*imapclient.Client, net.Conn, error) {
			conn, err := dialer.DialContext(ctx, "tcp", dovecotIMAPSAddr)
			if err != nil {
				return nil, nil, err
			}
			_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
			// Dovecot's listeners take a PROXY header first, as they get one
			// from the ports that face the LAN.
			if _, err := conn.Write([]byte(proxyLine(conn))); err != nil {
				_ = conn.Close()
				return nil, nil, err
			}
			// Loopback inside the container: there is nobody in between, and
			// the certificate is for the name clients use, not for 127.0.0.1.
			tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}) //nolint:gosec
			if err := tc.HandshakeContext(ctx); err != nil {
				_ = conn.Close()
				return nil, nil, err
			}
			return imapclient.New(tc, nil), conn, nil
		}
	}

	s.submit = func(ctx context.Context, login mailLogin, from string, rcpt []string, msg []byte) error {
		addr, implicit := bridge.SMTPEndpoint()
		conf, err := cert.tlsConfig()
		if err != nil {
			return err
		}
		conn, err := dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return fmt.Errorf("cannot reach bridge's SMTP server (it only runs while an account is signed in): %w", err)
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(mailOpTimeout))
		if err := smtpSubmit(conn, implicit, conf, login, from, rcpt, msg); err != nil {
			var failed *tlsFailure
			if errors.As(err, &failed) {
				cert.forget()
			}
			return err
		}
		return nil
	}

	web := publicClient()
	s.oneClick = func(ctx context.Context, link string) (int, string, error) { return oneClick(ctx, web, link) }
	return s
}

// tlsFailure is a TLS handshake that did not work out, which may mean that
// bridge has a new certificate.
type tlsFailure struct{ err error }

func (e *tlsFailure) Error() string {
	return "cannot set up TLS with bridge's SMTP server: " + e.err.Error()
}
func (e *tlsFailure) Unwrap() error { return e.err }

// smtpSubmit sends one message over a connection to an SMTP server that
// wants TLS and a sign-in, as bridge does.
func smtpSubmit(conn net.Conn, implicit bool, conf *tls.Config, login mailLogin, from string, rcpt []string, msg []byte) error {
	const host = "127.0.0.1"
	if implicit {
		tc := tls.Client(conn, conf)
		if err := tc.Handshake(); err != nil {
			return &tlsFailure{err}
		}
		conn = tc
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	if !implicit {
		if err := c.StartTLS(conf); err != nil {
			return &tlsFailure{err}
		}
	}
	if err := c.Auth(smtp.PlainAuth("", login.Login, login.Password, host)); err != nil {
		return fmt.Errorf("bridge did not accept the account's sign-in for sending: %w", err)
	}
	if err := c.Mail(from); err != nil {
		return fmt.Errorf("the sender %s was refused: %w", from, err)
	}
	for _, r := range rcpt {
		if err := c.Rcpt(r); err != nil {
			return fmt.Errorf("the recipient %s was refused: %w", r, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("the message was refused: %w", err)
	}
	return c.Quit()
}

// Run closes sessions that nobody used for a while, and all of them at the end.
func (s *mailStore) Run(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			s.closeIdle(0)
			return
		case <-ticker.C:
			s.closeIdle(mailIdleTimeout)
		}
	}
}

func (s *mailStore) closeIdle(after time.Duration) {
	s.mu.Lock()
	conns := make([]*mailConn, 0, len(s.conns))
	for _, mc := range s.conns {
		conns = append(conns, mc)
	}
	s.mu.Unlock()

	for _, mc := range conns {
		// A session in use is not idle: leave it alone.
		if !mc.mu.TryLock() {
			continue
		}
		if mc.c != nil && time.Since(mc.used) >= after {
			mc.close()
		}
		mc.mu.Unlock()
	}
}

// mailConn is the session with the mail server for one mailbox.
type mailConn struct {
	mu       sync.Mutex
	c        *imapclient.Client
	raw      net.Conn
	password string
	selected string
	used     time.Time

	// The folders as last listed, without counts: every call looks folders
	// up by name.
	listed   []mailFolder
	listedAt time.Time
	// proton says that the server keeps folders of the user under
	// "Folders/" and labels under "Labels/", as bridge does.
	proton bool
}

func (mc *mailConn) close() {
	if mc.c != nil {
		_ = mc.c.Close()
	}
	mc.c, mc.raw, mc.selected, mc.listed = nil, nil, "", nil
}

// known lists the folders, from memory if they were listed a moment ago.
func (mc *mailConn) known() ([]mailFolder, error) {
	if mc.listed != nil && time.Since(mc.listedAt) < 30*time.Second {
		return mc.listed, nil
	}
	list, err := mc.folders(false)
	if err != nil {
		return nil, err
	}
	mc.listed, mc.listedAt = list, time.Now()
	return list, nil
}

// forgetFolders is for after folders were made, renamed or removed.
func (mc *mailConn) forgetFolders() { mc.listed = nil }

func (mc *mailConn) closed() bool {
	select {
	case <-mc.c.Closed():
		return true
	default:
		return false
	}
}

// session runs fn with the session for a mailbox, opening one if needed.
// Calls for the same mailbox take turns.
func (s *mailStore) session(ctx context.Context, login mailLogin, fn func(*mailConn) error) error {
	key := strings.ToLower(login.Login)
	s.mu.Lock()
	mc := s.conns[key]
	if mc == nil {
		mc = &mailConn{}
		s.conns[key] = mc
	}
	s.mu.Unlock()

	mc.mu.Lock()
	defer mc.mu.Unlock()

	if mc.c != nil && (mc.password != login.Password || mc.closed()) {
		mc.close()
	}
	if mc.c != nil && time.Since(mc.used) > 20*time.Second {
		// The server may have hung up in the meantime.
		_ = mc.raw.SetDeadline(time.Now().Add(10 * time.Second))
		if err := mc.c.Noop().Wait(); err != nil {
			mc.close()
		}
	}
	if mc.c == nil {
		c, raw, err := s.connect(ctx)
		if err != nil {
			return fmt.Errorf("cannot reach the mail server inside the container: %w", err)
		}
		_ = raw.SetDeadline(time.Now().Add(15 * time.Second))
		if err := c.Login(login.Login, login.Password).Wait(); err != nil {
			_ = c.Close()
			return fmt.Errorf("the mail server did not accept the sign-in for %s: %w", login.Login, err)
		}
		mc.c, mc.raw, mc.password, mc.selected = c, raw, login.Password, ""
	}

	deadline := time.Now().Add(mailOpTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = mc.raw.SetDeadline(deadline)

	err := fn(mc)
	mc.used = time.Now()
	if err != nil {
		mc.selected = ""
		// A "no" from the server or from a tool leaves the session usable. A
		// connection that broke or ran out of time is in an unknown state.
		var network net.Error
		if mc.closed() || errors.As(err, &network) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
			errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			mc.close()
		}
	}
	return err
}

// mailFolder is a folder or label of a mailbox.
type mailFolder struct {
	Name     string `json:"name" jsonschema:"full name, to be used wherever a folder is asked for"`
	Role     string `json:"role,omitempty" jsonschema:"inbox, sent, drafts, trash, spam, archive, all (every message), starred, folder (one made by the user) or label"`
	Messages uint32 `json:"messages"`
	Unread   uint32 `json:"unread"`
}

// folderRole says what a folder is for, from what the server says about it
// and, failing that, from the names bridge gives its folders.
func folderRole(name string, attrs []imap.MailboxAttr) string {
	for _, a := range attrs {
		switch a {
		case imap.MailboxAttrSent:
			return "sent"
		case imap.MailboxAttrDrafts:
			return "drafts"
		case imap.MailboxAttrTrash:
			return "trash"
		case imap.MailboxAttrJunk:
			return "spam"
		case imap.MailboxAttrArchive:
			return "archive"
		case imap.MailboxAttrAll:
			return "all"
		case imap.MailboxAttrFlagged:
			return "starred"
		}
	}
	switch lower := strings.ToLower(name); {
	case lower == "inbox":
		return "inbox"
	case lower == "sent":
		return "sent"
	case lower == "drafts":
		return "drafts"
	case lower == "trash":
		return "trash"
	case lower == "spam":
		return "spam"
	case lower == "archive":
		return "archive"
	case lower == "all mail":
		return "all"
	case lower == "starred":
		return "starred"
	case strings.HasPrefix(lower, "labels/"):
		return "label"
	case strings.HasPrefix(lower, "folders/"):
		return "folder"
	}
	return ""
}

// folders lists the folders that hold mail, with their counts if asked.
func (mc *mailConn) folders(counts bool) ([]mailFolder, error) {
	status := &imap.StatusOptions{NumMessages: true, NumUnseen: true}
	var options *imap.ListOptions
	listStatus := counts && mc.c.Caps().Has(imap.CapListStatus)
	if listStatus {
		options = &imap.ListOptions{ReturnStatus: status}
	}
	list, err := mc.c.List("", "*", options).Collect()
	if err != nil {
		return nil, err
	}

	var out []mailFolder
	for _, l := range list {
		switch lower := strings.ToLower(l.Mailbox); {
		case lower == "folders", lower == "labels", strings.HasPrefix(lower, "folders/"), strings.HasPrefix(lower, "labels/"):
			mc.proton = true
		}
		selectable := true
		for _, a := range l.Attrs {
			if a == imap.MailboxAttrNoSelect || a == imap.MailboxAttrNonExistent {
				selectable = false
			}
		}
		if !selectable {
			continue
		}
		f := mailFolder{Name: l.Mailbox, Role: folderRole(l.Mailbox, l.Attrs)}
		if strings.EqualFold(f.Name, "INBOX") {
			f.Name = "INBOX"
		}
		st := l.Status
		if counts && st == nil {
			if st, err = mc.c.Status(l.Mailbox, status).Wait(); err != nil {
				return nil, fmt.Errorf("cannot count the messages in %s: %w", l.Mailbox, err)
			}
		}
		if st != nil {
			if st.NumMessages != nil {
				f.Messages = *st.NumMessages
			}
			if st.NumUnseen != nil {
				f.Unread = *st.NumUnseen
			}
		}
		out = append(out, f)
	}
	sort.SliceStable(out, func(i, j int) bool { return folderOrder(out[i]) < folderOrder(out[j]) })
	return out, nil
}

// folderOrder puts the folders everybody has first, in the order people
// expect them.
func folderOrder(f mailFolder) int {
	for i, role := range []string{"inbox", "drafts", "sent", "starred", "archive", "spam", "trash", "all", "folder", "label"} {
		if f.Role == role {
			return i
		}
	}
	return 100
}

func (mc *mailConn) sel(folder string) error {
	if mc.selected == folder {
		return nil
	}
	mc.selected = ""
	if _, err := mc.c.Select(folder, nil).Wait(); err != nil {
		return fmt.Errorf("cannot open the folder %q: %w", folder, err)
	}
	mc.selected = folder
	return nil
}

func uidSet(uids []uint32) imap.UIDSet {
	var set imap.UIDSet
	for _, u := range uids {
		set.AddNum(imap.UID(u))
	}
	return set
}

// summaryItems is what a listing needs of each message.
var summaryItems = &imap.FetchOptions{
	UID: true, Flags: true, Envelope: true, InternalDate: true, RFC822Size: true,
	BodyStructure: &imap.FetchItemBodyStructure{Extended: true},
}

// threadHeaders are the headers that tie the messages of a conversation
// together.
var threadHeaders = &imap.FetchItemBodySection{
	Specifier: imap.PartSpecifierHeader, HeaderFields: []string{"Message-Id", "References", "In-Reply-To"}, Peek: true,
}

// search finds messages in a folder and returns a page of them, newest
// first, along with how many there are. Parts of the messages come along
// if asked for.
func (mc *mailConn) search(folder string, criteria *imap.SearchCriteria, limit, offset int, parts ...*imap.FetchItemBodySection) (int, []*imapclient.FetchMessageBuffer, error) {
	if err := mc.sel(folder); err != nil {
		return 0, nil, err
	}
	found, err := mc.c.UIDSearch(criteria, nil).Wait()
	if err != nil {
		return 0, nil, fmt.Errorf("the search in %q failed: %w", folder, err)
	}
	uids := found.AllUIDs()
	// UIDs are handed out in order of arrival.
	sort.Slice(uids, func(i, j int) bool { return uids[i] > uids[j] })
	total := len(uids)
	if offset >= total {
		return total, nil, nil
	}
	uids = uids[offset:min(total, offset+limit)]

	var set imap.UIDSet
	set.AddNum(uids...)
	items := *summaryItems
	items.BodySection = parts
	msgs, err := mc.c.Fetch(set, &items).Collect()
	if err != nil {
		return 0, nil, fmt.Errorf("cannot read the messages found in %q: %w", folder, err)
	}
	sort.Slice(msgs, func(i, j int) bool { return msgs[i].UID > msgs[j].UID })
	return total, msgs, nil
}

var wholeMessage = &imap.FetchItemBodySection{Peek: true}

// fetch reads one whole message without marking it as read.
func (mc *mailConn) fetch(folder string, uid uint32) (*imapclient.FetchMessageBuffer, []byte, error) {
	if err := mc.sel(folder); err != nil {
		return nil, nil, err
	}
	msgs, err := mc.c.Fetch(uidSet([]uint32{uid}), &imap.FetchOptions{
		UID: true, Flags: true, InternalDate: true, RFC822Size: true,
		BodySection: []*imap.FetchItemBodySection{wholeMessage},
	}).Collect()
	if err != nil {
		return nil, nil, fmt.Errorf("cannot read message %d in %q: %w", uid, folder, err)
	}
	for _, m := range msgs {
		if uint32(m.UID) == uid {
			if raw := m.FindBodySection(wholeMessage); raw != nil {
				return m, raw, nil
			}
		}
	}
	return nil, nil, fmt.Errorf("there is no message with uid %d in %q. A uid belongs to one folder: a message that was moved has a new one in the folder it went to", uid, folder)
}

// exist returns which of the uids are in the folder.
func (mc *mailConn) exist(folder string, uids []uint32) ([]uint32, error) {
	if err := mc.sel(folder); err != nil {
		return nil, err
	}
	found, err := mc.c.UIDSearch(&imap.SearchCriteria{UID: []imap.UIDSet{uidSet(uids)}}, nil).Wait()
	if err != nil {
		return nil, err
	}
	var out []uint32
	for _, u := range found.AllUIDs() {
		out = append(out, uint32(u))
	}
	return out, nil
}

func (mc *mailConn) store(folder string, uids []uint32, op imap.StoreFlagsOp, flags ...imap.Flag) error {
	if err := mc.sel(folder); err != nil {
		return err
	}
	return mc.c.Store(uidSet(uids), &imap.StoreFlags{Op: op, Silent: true, Flags: flags}, nil).Close()
}

// move takes messages to another folder. It returns their uids there, in
// the order of uids, if the server tells.
func (mc *mailConn) move(folder string, uids []uint32, dest string) ([]uint32, error) {
	if err := mc.sel(folder); err != nil {
		return nil, err
	}
	if !mc.c.Caps().Has(imap.CapMove) && !mc.c.Caps().Has(imap.CapUIDPlus) {
		// Without either, a move would also expunge messages that another
		// mail client marked as deleted.
		return nil, errors.New("the mail server cannot move single messages")
	}
	data, err := mc.c.Move(uidSet(uids), dest).Wait()
	if err != nil {
		return nil, err
	}
	return newUIDs(uids, data.SourceUIDs, data.DestUIDs), nil
}

// newUIDs pairs the uids messages had with the ones they got, as far as the
// server said.
func newUIDs(uids []uint32, source, dest imap.NumSet) []uint32 {
	src, ok1 := source.(imap.UIDSet)
	dst, ok2 := dest.(imap.UIDSet)
	if !ok1 || !ok2 {
		return nil
	}
	from, ok1 := src.Nums()
	to, ok2 := dst.Nums()
	if !ok1 || !ok2 || len(from) != len(to) {
		return nil
	}
	at := map[uint32]uint32{}
	for i := range from {
		at[uint32(from[i])] = uint32(to[i])
	}
	out := make([]uint32, 0, len(uids))
	for _, u := range uids {
		if at[u] == 0 {
			return nil
		}
		out = append(out, at[u])
	}
	return out
}

func (mc *mailConn) copyTo(folder string, uids []uint32, dest string) error {
	if err := mc.sel(folder); err != nil {
		return err
	}
	_, err := mc.c.Copy(uidSet(uids), dest).Wait()
	return err
}

// expunge removes messages from a folder for good.
func (mc *mailConn) expunge(folder string, uids []uint32) error {
	if !mc.c.Caps().Has(imap.CapUIDPlus) {
		return errors.New("the mail server cannot remove single messages")
	}
	if err := mc.store(folder, uids, imap.StoreFlagsAdd, imap.FlagDeleted); err != nil {
		return err
	}
	return mc.c.UIDExpunge(uidSet(uids)).Close()
}

// add puts a message into a folder and returns its uid there, or zero if
// the server does not tell.
func (mc *mailConn) add(folder string, msg []byte, flags ...imap.Flag) (uint32, error) {
	// The time is given, as servers differ in what they take it to be otherwise.
	cmd := mc.c.Append(folder, int64(len(msg)), &imap.AppendOptions{Flags: flags, Time: time.Now()})
	if _, err := cmd.Write(msg); err != nil {
		return 0, err
	}
	if err := cmd.Close(); err != nil {
		return 0, err
	}
	data, err := cmd.Wait()
	if err != nil {
		return 0, err
	}
	return uint32(data.UID), nil
}
