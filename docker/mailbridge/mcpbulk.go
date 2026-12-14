package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Tools for work on many messages at once: doing something to everything a
// search finds, and seeing who the mail in a folder is from. An assistant
// could do both by paging through search_messages, at the price of reading
// every summary; here the mail server does the looking.

// bulkBudget is how long a call keeps starting new batches. What is left
// after that is for the batch that runs and for the answer.
var bulkBudget = 30 * time.Second

// bulkBatch is how many messages are changed with one command.
var bulkBatch = maxBatch

const (
	// scanChunk is how many messages are read at a time when a tool looks
	// at every message of a folder.
	scanChunk = 2000
	// scanMost is how many messages such a tool looks at in all.
	scanMost = 30000
)

// uidsIn finds the messages of a folder that match, newest first.
func (mc *mailConn) uidsIn(folder string, criteria *imap.SearchCriteria) ([]uint32, error) {
	if err := mc.sel(folder); err != nil {
		return nil, err
	}
	found, err := mc.c.UIDSearch(criteria, nil).Wait()
	if err != nil {
		return nil, fmt.Errorf("the search in %q failed: %w", folder, err)
	}
	all := found.AllUIDs()
	uids := make([]uint32, len(all))
	for i, u := range all {
		uids[i] = uint32(u)
	}
	sort.Slice(uids, func(i, j int) bool { return uids[i] > uids[j] })
	return uids, nil
}

// --- doing something to everything that matches -------------------------------------------

type bulkInput struct {
	matchInput
	Action      string `json:"action" jsonschema:"what to do with every message that matches: mark_read, mark_unread, star, unstar, move, trash, add_label or remove_label"`
	Destination string `json:"destination,omitempty" jsonschema:"for move: the folder to move to, by name or role, such as archive"`
	Label       string `json:"label,omitempty" jsonschema:"for add_label and remove_label: the name of the label"`
	WholeFolder bool   `json:"whole_folder,omitempty" jsonschema:"has to be true to act on every message there is, when no condition is given"`
	DryRun      bool   `json:"dry_run,omitempty" jsonschema:"only count what would be changed and show some of it, without changing anything"`
	Continue    string `json:"continue,omitempty" jsonschema:"where to go on, when an earlier call ran out of time and gave this"`
}

// bulkWork is the matches in one folder.
type bulkWork struct {
	folder mailFolder
	uids   []uint32
}

// bulkVerb says what an action does, for the answer: "Moved 3 messages to X".
func bulkVerb(action string, n int, dest string) string {
	what := count(n, "message")
	switch action {
	case "mark_read":
		return "Marked " + what + " as read"
	case "mark_unread":
		return "Marked " + what + " as unread"
	case "star":
		return "Starred " + what
	case "unstar":
		return "Took the star off " + what
	case "move", "trash":
		return "Moved " + what + " to " + dest
	case "add_label":
		return "Added the label " + dest + " to " + what
	}
	return "Took the label " + dest + " off " + what
}

func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}

// perFolder lists how many messages each folder has in a piece of work, if
// there is more than one folder.
func perFolder(n map[string]int, order []bulkWork) string {
	var parts []string
	for _, w := range order {
		if n[w.folder.Name] > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", w.folder.Name, n[w.folder.Name]))
		}
	}
	if len(parts) < 2 {
		return ""
	}
	return " (" + strings.Join(parts, ", ") + ")"
}

func (t *mailTools) bulkUpdate(ctx context.Context, in bulkInput) (*mcp.CallToolResult, error) {
	action := strings.ToLower(strings.TrimSpace(in.Action))
	switch action {
	case "mark_read", "mark_unread", "star", "unstar", "move", "trash", "add_label", "remove_label":
	case "":
		return nil, errors.New("say what to do with the messages, with action: mark_read, mark_unread, star, unstar, move, trash, add_label or remove_label")
	default:
		return nil, fmt.Errorf("there is no action %q. There is: mark_read, mark_unread, star, unstar, move, trash, add_label and remove_label", in.Action)
	}
	criteria, err := in.criteria()
	if err != nil {
		return nil, err
	}
	// Messages that are the way the action leaves them are not matches, so
	// a call that is repeated goes on where the one before stopped.
	switch action {
	case "mark_read":
		criteria.NotFlag = append(criteria.NotFlag, imap.FlagSeen)
	case "mark_unread":
		criteria.Flag = append(criteria.Flag, imap.FlagSeen)
	case "star":
		criteria.NotFlag = append(criteria.NotFlag, imap.FlagFlagged)
	case "unstar":
		criteria.Flag = append(criteria.Flag, imap.FlagFlagged)
	}

	started := time.Now()
	var text string
	err = t.with(ctx, in.Account, func(_ context.Context, mc *mailConn, login mailLogin) error {
		// Where the messages go, for the actions that take them somewhere.
		var dest mailFolder
		var err error
		switch action {
		case "move":
			if strings.TrimSpace(in.Destination) == "" {
				return errors.New("say where to move the messages to, with destination")
			}
			if dest, err = mc.find(in.Destination); err != nil {
				return err
			}
			switch dest.Role {
			case "label":
				return fmt.Errorf("%s is a label: use the action add_label for it", dest.Name)
			case "all", "starred":
				return fmt.Errorf("nothing can be moved to %s", dest.Name)
			}
		case "trash":
			if dest, err = mc.byRole("trash"); err != nil {
				return err
			}
		case "add_label", "remove_label":
			if strings.TrimSpace(in.Label) == "" {
				return errors.New("say which label, with label")
			}
			if dest, err = mc.findLabel(in.Label); err != nil {
				return err
			}
		}

		// Where to look.
		var folders []mailFolder
		switch {
		case action == "remove_label":
			// A label comes off the messages that are under it, which is
			// where they are looked for.
			if in.AllFolders {
				return errors.New("to take a label off, messages are looked for under the label itself: leave all_folders out")
			}
			if name := strings.TrimSpace(in.Folder); name != "" {
				if f, err := mc.find(name); err != nil || f.Name != dest.Name {
					return fmt.Errorf("to take a label off, messages are looked for under the label itself: leave folder out, and narrow down with the other conditions")
				}
			}
			folders = []mailFolder{dest}
		case in.AllFolders:
			list, err := mc.everywhere()
			if err != nil {
				return err
			}
			// What was thrown away or is not written yet is left alone,
			// unless its folder is named.
			for _, f := range list {
				switch f.Role {
				case "trash", "spam", "drafts":
				default:
					if f.Name != dest.Name {
						folders = append(folders, f)
					}
				}
			}
		default:
			f, err := mc.find(firstOf(strings.TrimSpace(in.Folder), "INBOX"))
			if err != nil {
				return err
			}
			if f.Name == dest.Name {
				switch action {
				case "add_label":
					return fmt.Errorf("the messages under %s carry that label already", dest.Name)
				default:
					return fmt.Errorf("the messages in %s are there already", dest.Name)
				}
			}
			if action == "move" || action == "trash" {
				if err := movable(f); err != nil {
					return err
				}
			}
			folders = []mailFolder{f}
		}

		where := "all folders"
		if len(folders) == 1 {
			where = folders[0].Name
		}
		if !in.narrowed() && !in.WholeFolder && !in.DryRun {
			return fmt.Errorf("no condition was given, which means every message in %s. If that is what is wanted, say so with whole_folder; a dry_run shows how many that is", where)
		}

		// Where an earlier call stopped: at a uid in a folder. The folders
		// before that one are done, and so are the newer messages in it.
		resumeAt, resumeIn := uint32(0), ""
		if token := strings.TrimSpace(in.Continue); token != "" {
			uid, name, found := strings.Cut(token, "@")
			n, err := strconv.ParseUint(uid, 10, 32)
			at := -1
			for i, f := range folders {
				if f.Name == name {
					at = i
				}
			}
			if !found || err != nil || at < 0 {
				return fmt.Errorf("%q is not something to continue from: call again without continue", in.Continue)
			}
			resumeAt, resumeIn, folders = uint32(n), name, folders[at:]
		}

		var work []bulkWork
		total := 0
		for _, f := range folders {
			uids, err := mc.uidsIn(f.Name, criteria)
			if err != nil {
				return err
			}
			if f.Name == resumeIn {
				older := uids[:0]
				for _, u := range uids {
					if u < resumeAt {
						older = append(older, u)
					}
				}
				uids = older
			}
			if len(uids) > 0 {
				work = append(work, bulkWork{f, uids})
				total += len(uids)
			}
		}
		matched := map[string]int{}
		for _, w := range work {
			matched[w.folder.Name] = len(w.uids)
		}

		if total == 0 {
			text = fmt.Sprintf("No message in %s matches, so nothing was changed.", where)
			if action == "mark_read" || action == "mark_unread" || action == "star" || action == "unstar" {
				text = fmt.Sprintf("No message in %s matches that is not marked that way already, so nothing was changed.", where)
			}
			return nil
		}

		if in.DryRun {
			var b strings.Builder
			match := "messages match"
			if total == 1 {
				match = "message matches"
			}
			fmt.Fprintf(&b, "%d %s in %s%s. Nothing was changed. Without dry_run, this call would have %s.\n\nThe newest of them:\n",
				total, match, where, perFolder(matched, work), lowerFirst(bulkVerb(action, total, dest.Name)))
			// The newest of each folder, and of those the newest.
			var newest []messageSummary
			for i, w := range work {
				if i == 8 {
					break
				}
				if err := mc.sel(w.folder.Name); err != nil {
					return err
				}
				msgs, err := mc.c.Fetch(uidSet(w.uids[:min(5, len(w.uids))]), &imap.FetchOptions{UID: true, Envelope: true, InternalDate: true}).Collect()
				if err != nil {
					return err
				}
				for _, m := range msgs {
					newest = append(newest, summarize(w.folder.Name, m))
				}
			}
			sort.SliceStable(newest, func(i, j int) bool {
				if !newest[i].at.Equal(newest[j].at) {
					return newest[i].at.After(newest[j].at)
				}
				return newest[i].UID > newest[j].UID
			})
			for _, s := range newest[:min(5, len(newest))] {
				fmt.Fprintf(&b, "- %s, %s: %s (%s)\n", firstOf(s.Date, "no date"), firstOf(s.From, "no sender"), firstOf(s.Subject, "no subject"), s.Folder)
			}
			text = strings.TrimRight(b.String(), "\n")
			return nil
		}

		done := 0
		did := map[string]int{}
		stopped := ""
		var failed error
	folders:
		for _, w := range work {
			for rest := w.uids; len(rest) > 0; {
				// Every call gets something done, however slow the server is.
				if done > 0 && time.Since(started) > bulkBudget {
					stopped = fmt.Sprintf("%d@%s", rest[0]+1, w.folder.Name)
					break folders
				}
				batch := rest[:min(len(rest), bulkBatch)]
				switch action {
				case "mark_read":
					failed = mc.store(w.folder.Name, batch, imap.StoreFlagsAdd, imap.FlagSeen)
				case "mark_unread":
					failed = mc.store(w.folder.Name, batch, imap.StoreFlagsDel, imap.FlagSeen)
				case "star":
					failed = mc.store(w.folder.Name, batch, imap.StoreFlagsAdd, imap.FlagFlagged)
				case "unstar":
					failed = mc.store(w.folder.Name, batch, imap.StoreFlagsDel, imap.FlagFlagged)
				case "move", "trash":
					_, failed = mc.move(w.folder.Name, batch, dest.Name)
				case "add_label":
					failed = mc.copyTo(w.folder.Name, batch, dest.Name)
				case "remove_label":
					failed = mc.expunge(w.folder.Name, batch)
				}
				if failed != nil {
					break folders
				}
				done += len(batch)
				did[w.folder.Name] += len(batch)
				rest = rest[len(batch):]
			}
		}
		if done > 0 {
			log.Printf("MCP: %s: %s, found by a search in %s", login.Login, lowerFirst(bulkVerb(action, done, dest.Name)), where)
		}
		if failed != nil {
			if done == 0 {
				return failed
			}
			return fmt.Errorf("%s%s, and then it failed with %d still to do: %w", bulkVerb(action, done, dest.Name), perFolder(did, work), total-done, failed)
		}

		text = bulkVerb(action, done, dest.Name) + perFolder(did, work) + "."
		if stopped != "" {
			text = fmt.Sprintf("%s%s so far, of %d that match: this call ran out of time. ", bulkVerb(action, done, dest.Name), perFolder(did, work), total)
			if action == "add_label" {
				// The messages still match, so the next call has to be told
				// where this one got to.
				text += fmt.Sprintf("To go on, call again with the same arguments and continue %q.", stopped)
			} else {
				text += "To go on, call again with the same arguments."
			}
		}
		if t.store.dovecot && action == "remove_label" && done > 50 {
			text += " Mailbridge may hold this back from Proton until somebody approves it on its web page, as it does when many messages leave at once: get_sync_status tells."
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return say("%s", text)
}

// --- who the mail is from -----------------------------------------------------------------

type sendersInput struct {
	matchInput
	GroupBy string `json:"group_by,omitempty" jsonschema:"sender (the default) to count each address, domain to count everything after the @ together"`
	Limit   int    `json:"limit,omitempty" jsonschema:"how many senders to return: 25 if left out, at most 200"`
}

type senderExample struct {
	Folder  string `json:"folder"`
	UID     uint32 `json:"uid"`
	Subject string `json:"subject"`
	Date    string `json:"date,omitempty"`
}

type senderInfo struct {
	Sender      string        `json:"sender" jsonschema:"the address, or the domain when counting by domain"`
	Name        string        `json:"name,omitempty" jsonschema:"the name the sender last used"`
	Messages    int           `json:"messages"`
	Unread      int           `json:"unread"`
	Size        int64         `json:"size" jsonschema:"what the messages take up together, in bytes"`
	First       string        `json:"first,omitempty" jsonschema:"when the oldest of the messages arrived"`
	Unsubscribe bool          `json:"unsubscribe,omitempty" jsonschema:"true if the newest message says how to unsubscribe, which the unsubscribe tool can act on"`
	Newest      senderExample `json:"newest" jsonschema:"the newest message of this sender"`

	firstAt, newestAt time.Time
}

type sendersOutput struct {
	Messages int          `json:"messages" jsonschema:"how many messages were counted"`
	Senders  []senderInfo `json:"senders" jsonschema:"the senders with the most messages, most first"`
	Others   int          `json:"others,omitempty" jsonschema:"how many more senders there are that are not listed"`
	Note     string       `json:"note,omitempty"`
}

// unsubscribeHeader is the header in which a mailing list says how to leave it.
var unsubscribeHeader = &imap.FetchItemBodySection{
	Specifier: imap.PartSpecifierHeader, HeaderFields: []string{"List-Unsubscribe"}, Peek: true,
}

// scan reads what a count needs of messages, a part at a time, newest
// first, until time runs out. It returns how many it got through.
func (mc *mailConn) scan(folder string, uids []uint32, started time.Time, options *imap.FetchOptions, each func(*imapclient.FetchMessageBuffer)) (int, error) {
	if err := mc.sel(folder); err != nil {
		return 0, err
	}
	seen := 0
	for rest := uids; len(rest) > 0; {
		if seen > 0 && time.Since(started) > bulkBudget {
			break
		}
		chunk := rest[:min(len(rest), scanChunk)]
		msgs, err := mc.c.Fetch(uidSet(chunk), options).Collect()
		if err != nil {
			return seen, fmt.Errorf("cannot read the messages in %q: %w", folder, err)
		}
		for _, m := range msgs {
			each(m)
		}
		seen += len(chunk)
		rest = rest[len(chunk):]
	}
	return seen, nil
}

func (t *mailTools) listSenders(ctx context.Context, in sendersInput) (sendersOutput, error) {
	out := sendersOutput{Senders: []senderInfo{}}
	byDomain := false
	switch strings.ToLower(strings.TrimSpace(in.GroupBy)) {
	case "", "sender", "address":
	case "domain":
		byDomain = true
	default:
		return out, fmt.Errorf("group_by is sender or domain, not %q", in.GroupBy)
	}
	limit := in.Limit
	switch {
	case limit <= 0:
		limit = 25
	case limit > 200:
		limit = 200
	}
	criteria, err := in.criteria()
	if err != nil {
		return out, err
	}

	started := time.Now()
	err = t.with(ctx, in.Account, func(_ context.Context, mc *mailConn, _ mailLogin) error {
		var folders []mailFolder
		if in.AllFolders {
			list, err := mc.everywhere()
			if err != nil {
				return err
			}
			for _, f := range list {
				// What is sent or being written is from the user.
				if f.Role != "sent" && f.Role != "drafts" {
					folders = append(folders, f)
				}
			}
		} else {
			f, err := mc.find(firstOf(strings.TrimSpace(in.Folder), "INBOX"))
			if err != nil {
				return err
			}
			folders = []mailFolder{f}
		}

		senders := map[string]*senderInfo{}
		matched, left := 0, scanMost
		options := &imap.FetchOptions{UID: true, Flags: true, Envelope: true, InternalDate: true, RFC822Size: true,
			BodySection: []*imap.FetchItemBodySection{unsubscribeHeader}}
		for _, f := range folders {
			uids, err := mc.uidsIn(f.Name, criteria)
			if err != nil {
				return err
			}
			matched += len(uids)
			uids = uids[:min(len(uids), left)]
			n, err := mc.scan(f.Name, uids, started, options, func(m *imapclient.FetchMessageBuffer) {
				s := summarize(f.Name, m)
				address, name := "", ""
				if m.Envelope != nil && len(m.Envelope.From) > 0 {
					address, name = strings.ToLower(m.Envelope.From[0].Addr()), m.Envelope.From[0].Name
				}
				key := address
				if byDomain {
					if _, domain, ok := strings.Cut(address, "@"); ok {
						key = domain
					}
				}
				if key == "" {
					key = "(no sender)"
				}
				info := senders[key]
				if info == nil {
					info = &senderInfo{Sender: key}
					senders[key] = info
				}
				info.Messages++
				info.Size += m.RFC822Size
				if s.Unread {
					info.Unread++
				}
				if info.firstAt.IsZero() || (!s.at.IsZero() && s.at.Before(info.firstAt)) {
					info.firstAt = s.at
				}
				if info.Newest.UID == 0 || s.at.After(info.newestAt) {
					info.newestAt = s.at
					info.Newest = senderExample{Folder: f.Name, UID: s.UID, Subject: s.Subject, Date: s.Date}
					info.Unsubscribe = len(strings.TrimSpace(headerValue(m.FindBodySection(unsubscribeHeader)))) > 0
					if !byDomain {
						info.Name = name
					}
				}
			})
			if err != nil {
				return err
			}
			out.Messages += n
			left -= n
		}
		if out.Messages < matched {
			out.Note = fmt.Sprintf("These are the newest %d of %d messages that match: there was not the time to count more. Narrow it down with since and before to count the rest.", out.Messages, matched)
		}

		for _, info := range senders {
			if !info.firstAt.IsZero() {
				info.First = info.firstAt.Format(time.RFC3339)
			}
			out.Senders = append(out.Senders, *info)
		}
		sort.Slice(out.Senders, func(i, j int) bool {
			a, b := out.Senders[i], out.Senders[j]
			if a.Messages != b.Messages {
				return a.Messages > b.Messages
			}
			return a.Sender < b.Sender
		})
		if len(out.Senders) > limit {
			out.Others = len(out.Senders) - limit
			out.Senders = out.Senders[:limit]
		}
		return nil
	})
	return out, err
}

// headerValue is the value of the one header in a piece of a message that
// holds only that header.
func headerValue(section []byte) string {
	_, value, _ := strings.Cut(string(section), ":")
	return strings.Join(strings.Fields(value), " ")
}

// --- people ---------------------------------------------------------------------------------

type addressesInput struct {
	inAccount
	Query string `json:"query,omitempty" jsonschema:"part of a name or of an address. Left out, the people written to most lately are listed"`
	Limit int    `json:"limit,omitempty" jsonschema:"how many to return: 10 if left out, at most 50"`
}

type addressInfo struct {
	Address  string `json:"address"`
	Name     string `json:"name,omitempty"`
	Sent     int    `json:"sent" jsonschema:"how many of the messages looked at the user sent to this address"`
	Received int    `json:"received" jsonschema:"how many of the messages looked at came from this address"`
	Last     string `json:"last,omitempty" jsonschema:"when the newest of those messages arrived"`

	lastAt time.Time
}

type addressesOutput struct {
	Addresses []addressInfo `json:"addresses" jsonschema:"the best matches first: people the user wrote to come before people who only wrote to the user"`
	Note      string        `json:"note,omitempty"`
}

// addressSample is how many of the newest matches of a folder are looked at.
const addressSample = 300

func (t *mailTools) findAddresses(ctx context.Context, in addressesInput) (addressesOutput, error) {
	out := addressesOutput{Addresses: []addressInfo{}}
	query := strings.ToLower(strings.TrimSpace(in.Query))
	limit := in.Limit
	switch {
	case limit <= 0:
		limit = 10
	case limit > 50:
		limit = 50
	}
	header := func(key string) imap.SearchCriteria {
		return imap.SearchCriteria{Header: []imap.SearchCriteriaHeaderField{{Key: key, Value: query}}}
	}

	started := time.Now()
	err := t.with(ctx, in.Account, func(_ context.Context, mc *mailConn, login mailLogin) error {
		own := map[string]bool{}
		for _, a := range login.Addresses {
			own[strings.ToLower(a)] = true
		}
		list, err := mc.everywhere()
		if err != nil {
			return err
		}
		found := map[string]*addressInfo{}
		note := func(a imap.Address, at time.Time, sent bool) {
			address := strings.ToLower(a.Addr())
			if address == "" || !strings.Contains(address, "@") || own[address] {
				return
			}
			if query != "" && !strings.Contains(address, query) && !strings.Contains(strings.ToLower(a.Name), query) {
				return
			}
			info := found[address]
			if info == nil {
				info = &addressInfo{Address: address}
				found[address] = info
			}
			if sent {
				info.Sent++
			} else {
				info.Received++
			}
			if a.Name != "" && (info.Name == "" || at.After(info.lastAt)) {
				info.Name = a.Name
			}
			if at.After(info.lastAt) {
				info.lastAt = at
			}
		}

		for _, f := range list {
			var criteria *imap.SearchCriteria
			switch {
			case f.Role == "spam" || f.Role == "trash" || f.Role == "drafts":
				continue
			case query == "" && f.Role != "sent":
				// Without a name to look for, the people that matter are
				// the ones the user writes to.
				continue
			case query == "":
				criteria = &imap.SearchCriteria{}
			default:
				criteria = either([]imap.SearchCriteria{header("From"), header("To"), header("Cc")})
			}
			uids, err := mc.uidsIn(f.Name, criteria)
			if err != nil {
				return err
			}
			uids = uids[:min(len(uids), addressSample)]
			_, err = mc.scan(f.Name, uids, started, &imap.FetchOptions{UID: true, Envelope: true, InternalDate: true}, func(m *imapclient.FetchMessageBuffer) {
				e := m.Envelope
				if e == nil {
					return
				}
				at := m.InternalDate
				fromUser := f.Role == "sent"
				for _, a := range e.From {
					fromUser = fromUser || own[strings.ToLower(a.Addr())]
				}
				if fromUser {
					for _, group := range [][]imap.Address{e.To, e.Cc, e.Bcc} {
						for _, a := range group {
							note(a, at, true)
						}
					}
					return
				}
				for _, a := range e.From {
					note(a, at, false)
				}
				// The others a message went to are people too, but nobody
				// the user is known to deal with: they only count if they
				// turn up as a sender or as somebody written to.
			})
			if err != nil {
				return err
			}
		}

		for _, info := range found {
			if !info.lastAt.IsZero() {
				info.Last = info.lastAt.Format(time.RFC3339)
			}
			out.Addresses = append(out.Addresses, *info)
		}
		sort.Slice(out.Addresses, func(i, j int) bool {
			a, b := out.Addresses[i], out.Addresses[j]
			switch {
			case (a.Sent > 0) != (b.Sent > 0):
				return a.Sent > 0
			case a.Sent != b.Sent:
				return a.Sent > b.Sent
			case a.Received != b.Received:
				return a.Received > b.Received
			case !a.lastAt.Equal(b.lastAt):
				return a.lastAt.After(b.lastAt)
			}
			return a.Address < b.Address
		})
		out.Addresses = out.Addresses[:min(len(out.Addresses), limit)]
		if len(out.Addresses) == 0 {
			out.Note = "Nobody in the mail of this mailbox matches. Proton's contacts are not available here: only people who appear in mail can be found."
		}
		return nil
	})
	return out, err
}

// --- new mail -------------------------------------------------------------------------------

type newMailInput struct {
	inAccount
	Folder  string `json:"folder,omitempty" jsonschema:"folder to look in. The inbox if left out"`
	After   string `json:"after,omitempty" jsonschema:"the checkpoint an earlier call gave: only messages that arrived after it are returned"`
	Minutes int    `json:"minutes,omitempty" jsonschema:"instead of after: only messages that arrived in the last so many minutes"`
	Limit   int    `json:"limit,omitempty" jsonschema:"how many messages to return: 25 if left out, at most 100"`
}

type newMailOutput struct {
	Messages   []messageSummary `json:"messages" jsonschema:"the new messages, oldest first"`
	Checkpoint string           `json:"checkpoint" jsonschema:"pass as after with the next call to get what arrived since these messages"`
	More       int              `json:"more,omitempty" jsonschema:"how many more new messages there are: call again with the checkpoint to get them"`
	Note       string           `json:"note,omitempty"`
}

// uidState asks for the numbers that tell the messages of a folder apart
// over time: which run of uids it is in, and the uid the next message gets.
func (mc *mailConn) uidState(folder string) (validity, next uint32, err error) {
	// Opened afresh, so that the numbers are of now.
	mc.selected = ""
	data, err := mc.c.Select(folder, nil).Wait()
	if err != nil {
		return 0, 0, fmt.Errorf("cannot open the folder %q: %w", folder, err)
	}
	mc.selected = folder
	return data.UIDValidity, uint32(data.UIDNext), nil
}

func (t *mailTools) listNewMessages(ctx context.Context, in newMailInput) (newMailOutput, error) {
	out := newMailOutput{Messages: []messageSummary{}}
	limit := in.Limit
	switch {
	case limit <= 0:
		limit = 25
	case limit > 100:
		limit = 100
	}
	after := strings.TrimSpace(in.After)
	if after != "" && in.Minutes > 0 {
		return out, errors.New("give after or minutes, not both")
	}
	if in.Minutes < 0 {
		return out, errors.New("minutes cannot be less than nothing")
	}

	err := t.with(ctx, in.Account, func(_ context.Context, mc *mailConn, _ mailLogin) error {
		folder, err := mc.find(firstOf(strings.TrimSpace(in.Folder), "INBOX"))
		if err != nil {
			return err
		}
		validity, next, err := mc.uidState(folder.Name)
		if err != nil {
			return err
		}
		checkpoint := func(uid uint32) string { return fmt.Sprintf("%d.%d", validity, uid) }
		latest := uint32(0)
		if next > 0 {
			latest = next - 1
		}

		criteria := &imap.SearchCriteria{}
		var cutoff time.Time
		switch {
		case after != "":
			v, u, found := strings.Cut(after, ".")
			was, err1 := strconv.ParseUint(v, 10, 32)
			uid, err2 := strconv.ParseUint(u, 10, 32)
			if !found || err1 != nil || err2 != nil {
				return fmt.Errorf("%q is not a checkpoint. A checkpoint comes from an earlier call of this tool for the same folder", in.After)
			}
			if uint32(was) != validity {
				return fmt.Errorf("the folder %s was set up anew since that checkpoint was given, so it does not say any more where to go on. Call again without after to get a new checkpoint, and find recent mail with minutes or with search_messages", folder.Name)
			}
			if uint32(uid) >= latest {
				out.Checkpoint = after
				return nil
			}
			var set imap.UIDSet
			set.AddRange(imap.UID(uid+1), imap.UID(latest))
			criteria.UID = []imap.UIDSet{set}
		case in.Minutes > 0:
			cutoff = time.Now().Add(-time.Duration(in.Minutes) * time.Minute)
			// The server looks for whole days; the minutes are checked below.
			criteria.Since = cutoff.Add(-24 * time.Hour)
		default:
			// A first call: there is nothing to compare with yet.
			out.Checkpoint = checkpoint(latest)
			out.Note = "This is the checkpoint of now, and no messages: call again later with it as after to get what arrived in between. Unread mail is found with search_messages."
			return nil
		}

		uids, err := mc.uidsIn(folder.Name, criteria)
		if err != nil {
			return err
		}
		sort.Slice(uids, func(i, j int) bool { return uids[i] < uids[j] })
		if !cutoff.IsZero() && len(uids) > 0 {
			// Arrival times, to tell the last minutes from the last days.
			msgs, err := mc.c.Fetch(uidSet(uids), &imap.FetchOptions{UID: true, InternalDate: true}).Collect()
			if err != nil {
				return err
			}
			recent := uids[:0]
			arrived := map[uint32]time.Time{}
			for _, m := range msgs {
				arrived[uint32(m.UID)] = m.InternalDate
			}
			for _, u := range uids {
				if !arrived[u].Before(cutoff) {
					recent = append(recent, u)
				}
			}
			uids = recent
		}
		if len(uids) == 0 {
			out.Checkpoint = checkpoint(latest)
			return nil
		}

		page := uids[:min(len(uids), limit)]
		items := *summaryItems
		msgs, err := mc.c.Fetch(uidSet(page), &items).Collect()
		if err != nil {
			return fmt.Errorf("cannot read the new messages in %q: %w", folder.Name, err)
		}
		sort.Slice(msgs, func(i, j int) bool { return msgs[i].UID < msgs[j].UID })
		for _, m := range msgs {
			out.Messages = append(out.Messages, summarize(folder.Name, m))
		}
		out.More = len(uids) - len(page)
		// With more to come, the next call goes on after this page.
		out.Checkpoint = checkpoint(latest)
		if out.More > 0 {
			out.Checkpoint = checkpoint(page[len(page)-1])
		}
		return nil
	})
	return out, err
}
