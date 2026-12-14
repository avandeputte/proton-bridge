package main

import (
	"bytes"
	"fmt"
	"io"
	"mime"
	"path"
	"strings"
	"time"

	_ "github.com/emersion/go-message/charset" // mail in other character sets than UTF-8
	"github.com/emersion/go-message/mail"
	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// mailPart is a part of a message that is not its text: an attachment, or
// a picture shown inside the text.
type mailPart struct {
	Filename string
	Type     string
	// Params are parameters of the type that matter to who gets the part,
	// in a message that is written here.
	Params    map[string]string
	ContentID string
	Inline    bool
	Data      []byte
}

// parsedMail is a message taken apart.
type parsedMail struct {
	Header mail.Header
	Text   string // the text/plain parts
	HTML   string // the text/html parts
	Parts  []mailPart
}

// parseMail takes a message apart. What cannot be decoded is left out
// rather than failing the whole message.
func parseMail(raw []byte) (*parsedMail, error) {
	mr, err := mail.CreateReader(bytes.NewReader(raw))
	if mr == nil {
		return nil, fmt.Errorf("the message cannot be read: %w", err)
	}
	p := &parsedMail{Header: mr.Header}
	for {
		part, err := mr.NextPart()
		if part == nil {
			// The end, or a part that is too broken to go on from: err says
			// which, and either way this is all there is to read.
			_ = err
			break
		}
		data, _ := io.ReadAll(part.Body)

		switch h := part.Header.(type) {
		case *mail.InlineHeader:
			ct, params, _ := h.ContentType()
			_, dparams, _ := h.ContentDisposition()
			name := firstOf(dparams["filename"], params["name"])
			switch {
			case ct == "text/plain" && name == "", ct == "" && name == "":
				p.Text = joinText(p.Text, string(data))
			case ct == "text/html" && name == "":
				p.HTML = joinText(p.HTML, string(data))
			default:
				p.Parts = append(p.Parts, mailPart{Filename: name, Type: ct, Inline: true, Data: data,
					ContentID: strings.Trim(h.Get("Content-Id"), "<> ")})
			}
		case *mail.AttachmentHeader:
			ct, params, _ := h.ContentType()
			name, _ := h.Filename()
			p.Parts = append(p.Parts, mailPart{Filename: firstOf(name, params["name"]), Type: ct, Data: data,
				ContentID: strings.Trim(h.Get("Content-Id"), "<> ")})
		}
	}
	for i := range p.Parts {
		part := &p.Parts[i]
		if part.Type == "" {
			part.Type = "application/octet-stream"
		}
		if part.Filename == "" {
			part.Filename = fmt.Sprintf("attachment-%d%s", i+1, extensionFor(part.Type))
		}
	}
	return p, nil
}

func firstOf(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func joinText(a, b string) string {
	if strings.TrimSpace(a) == "" {
		return b
	}
	return strings.TrimRight(a, "\r\n") + "\n\n" + b
}

func extensionFor(mediaType string) string {
	switch mediaType {
	case "message/rfc822":
		return ".eml"
	case "text/calendar":
		return ".ics"
	case "text/plain":
		return ".txt"
	case "image/jpeg":
		return ".jpg"
	}
	if exts, _ := mime.ExtensionsByType(mediaType); len(exts) > 0 {
		return exts[0]
	}
	return ""
}

// body is the text of the message for somebody who reads text: the plain
// text part, or else the HTML part turned into text.
func (p *parsedMail) body() string {
	if strings.TrimSpace(p.Text) != "" {
		return normalizeText(p.Text)
	}
	return htmlToText(p.HTML)
}

// addresses reads a header that holds addresses, as well as it can.
func (p *parsedMail) addresses(key string) []*mail.Address {
	list, _ := p.Header.AddressList(key)
	return list
}

func (p *parsedMail) subject() string {
	if s, err := p.Header.Subject(); err == nil {
		return s
	}
	return p.Header.Get("Subject")
}

func (p *parsedMail) messageID() string {
	if id, err := p.Header.MessageID(); err == nil && id != "" {
		return id
	}
	return strings.Trim(p.Header.Get("Message-Id"), "<> ")
}

func formatAddress(a *mail.Address) string {
	if a.Name == "" {
		return a.Address
	}
	return a.Name + " <" + a.Address + ">"
}

func formatAddresses(list []*mail.Address) []string {
	out := make([]string, 0, len(list))
	for _, a := range list {
		out = append(out, formatAddress(a))
	}
	return out
}

func normalizeText(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(l, " \t")
	}
	return squeezeBlankLines(strings.Join(lines, "\n"))
}

// squeezeBlankLines leaves at most one empty line in a row.
func squeezeBlankLines(s string) string {
	var b strings.Builder
	empty := 0
	for _, line := range strings.Split(s, "\n") {
		if strings.TrimSpace(line) == "" {
			empty++
			continue
		}
		if b.Len() > 0 {
			b.WriteString("\n")
			if empty > 0 {
				b.WriteString("\n")
			}
		}
		empty = 0
		b.WriteString(line)
	}
	return b.String()
}

// --- HTML to text -------------------------------------------------------------------

// invisible are characters that mail uses for padding and tracking and that
// say nothing: soft hyphens, zero width spaces and joiners, byte order marks.
var invisible = strings.NewReplacer("\u00ad", "", "\u200b", "", "\u200c", "", "\u200d", "", "\u2060", "", "\ufeff", "", "\u034f", "", "\u00a0", " ")

// htmlToText turns the HTML of a message into text that reads like the
// message looks: paragraphs, lists, quotes, and links with their targets.
func htmlToText(src string) string {
	if strings.TrimSpace(src) == "" {
		return ""
	}
	doc, err := html.Parse(strings.NewReader(src))
	if err != nil {
		return src
	}
	var b strings.Builder
	renderHTML(&b, doc, false)
	return normalizeText(invisible.Replace(b.String()))
}

func attr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if a.Key == key {
			return a.Val
		}
	}
	return ""
}

func renderHTML(b *strings.Builder, n *html.Node, pre bool) {
	switch n.Type {
	case html.TextNode:
		text := n.Data
		if !pre {
			text = strings.Join(strings.Fields(text), " ")
			if text == "" {
				// Space between two words in separate elements.
				if n.Data != "" && b.Len() > 0 && !strings.HasSuffix(b.String(), " ") && !strings.HasSuffix(b.String(), "\n") {
					b.WriteString(" ")
				}
				return
			}
			if n.Data[0] == ' ' || n.Data[0] == '\n' || n.Data[0] == '\t' || n.Data[0] == '\r' {
				if b.Len() > 0 && !strings.HasSuffix(b.String(), " ") && !strings.HasSuffix(b.String(), "\n") {
					b.WriteString(" ")
				}
			}
			last := n.Data[len(n.Data)-1]
			if last == ' ' || last == '\n' || last == '\t' || last == '\r' {
				text += " "
			}
		}
		b.WriteString(text)
		return
	case html.ElementNode:
	case html.DocumentNode:
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			renderHTML(b, c, pre)
		}
		return
	default:
		return
	}

	children := func(pre bool) {
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			renderHTML(b, c, pre)
		}
	}
	lineBreak := func(lines int) {
		s := b.String()
		if s == "" {
			return
		}
		have := len(s) - len(strings.TrimRight(s, "\n"))
		for ; have < lines; have++ {
			b.WriteString("\n")
		}
	}

	switch n.DataAtom {
	case atom.Script, atom.Style, atom.Head, atom.Title, atom.Noscript, atom.Template, atom.Svg, atom.Object, atom.Iframe:
		return
	case atom.Br:
		b.WriteString("\n")
	case atom.Hr:
		lineBreak(1)
		b.WriteString("----------\n")
	case atom.P, atom.H1, atom.H2, atom.H3, atom.H4, atom.H5, atom.H6, atom.Table, atom.Ul, atom.Ol, atom.Dl:
		lineBreak(2)
		children(pre)
		lineBreak(2)
	case atom.Pre:
		lineBreak(2)
		children(true)
		lineBreak(2)
	case atom.Div, atom.Tr, atom.Section, atom.Article, atom.Header, atom.Footer, atom.Address, atom.Dt, atom.Dd, atom.Center:
		lineBreak(1)
		children(pre)
		lineBreak(1)
	case atom.Li:
		lineBreak(1)
		b.WriteString("- ")
		children(pre)
		lineBreak(1)
	case atom.Td, atom.Th:
		children(pre)
		if !strings.HasSuffix(b.String(), "\n") {
			b.WriteString(" ")
		}
	case atom.Blockquote:
		var inner strings.Builder
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			renderHTML(&inner, c, pre)
		}
		lineBreak(2)
		for _, line := range strings.Split(strings.Trim(squeezeBlankLines(inner.String()), "\n"), "\n") {
			b.WriteString(strings.TrimRight("> "+line, " ") + "\n")
		}
		lineBreak(2)
	case atom.A:
		var inner strings.Builder
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			renderHTML(&inner, c, pre)
		}
		text := strings.TrimSpace(inner.String())
		href := strings.TrimSpace(attr(n, "href"))
		target := strings.TrimPrefix(href, "mailto:")
		linked := strings.HasPrefix(href, "http://") || strings.HasPrefix(href, "https://") || strings.HasPrefix(href, "mailto:")
		switch {
		case text == "" && linked:
			b.WriteString("<" + target + ">")
		case linked && !strings.Contains(text, strings.TrimSuffix(target, "/")):
			b.WriteString(text + " <" + target + ">")
		default:
			b.WriteString(inner.String())
		}
	case atom.Img:
		if alt := strings.TrimSpace(attr(n, "alt")); alt != "" {
			b.WriteString("[" + alt + "]")
		}
	default:
		children(pre)
	}
}

// --- writing a message ----------------------------------------------------------------

// outgoing is a message to be sent or kept as a draft.
type outgoing struct {
	From        *mail.Address
	To, Cc, Bcc []*mail.Address
	Subject     string
	Text        string
	HTML        string
	InReplyTo   string   // message id this answers
	References  []string // message ids of the conversation so far
	Attachments []mailPart
}

func (o *outgoing) recipients() []string {
	seen := map[string]bool{}
	var out []string
	for _, list := range [][]*mail.Address{o.To, o.Cc, o.Bcc} {
		for _, a := range list {
			if key := strings.ToLower(a.Address); !seen[key] {
				seen[key] = true
				out = append(out, a.Address)
			}
		}
	}
	return out
}

// build writes the message out. Bcc is kept in a draft and left out of
// what is sent.
func (o *outgoing) build(withBcc bool) ([]byte, error) {
	var h mail.Header
	h.SetDate(time.Now())
	h.SetAddressList("From", []*mail.Address{o.From})
	if len(o.To) > 0 {
		h.SetAddressList("To", o.To)
	}
	if len(o.Cc) > 0 {
		h.SetAddressList("Cc", o.Cc)
	}
	if withBcc && len(o.Bcc) > 0 {
		h.SetAddressList("Bcc", o.Bcc)
	}
	h.SetSubject(o.Subject)
	host := "mailbridge.invalid"
	if _, domain, ok := strings.Cut(o.From.Address, "@"); ok && domain != "" {
		host = domain
	}
	if err := h.GenerateMessageIDWithHostname(host); err != nil {
		return nil, err
	}
	if o.InReplyTo != "" {
		h.SetMsgIDList("In-Reply-To", []string{o.InReplyTo})
	}
	if len(o.References) > 0 {
		h.SetMsgIDList("References", o.References)
	}
	h.Set("Mime-Version", "1.0")

	textHeader := func(mediaType string) mail.InlineHeader {
		var ih mail.InlineHeader
		ih.SetContentType(mediaType, map[string]string{"charset": "utf-8"})
		return ih
	}
	writeText := func(w io.WriteCloser, err error, text string) error {
		if err != nil {
			return err
		}
		if _, err := io.WriteString(w, strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\n", "\r\n")); err != nil {
			return err
		}
		return w.Close()
	}
	writeTexts := func(iw *mail.InlineWriter) error {
		if o.Text != "" || o.HTML == "" {
			w, err := iw.CreatePart(textHeader("text/plain"))
			if err := writeText(w, err, o.Text); err != nil {
				return err
			}
		}
		if o.HTML != "" {
			w, err := iw.CreatePart(textHeader("text/html"))
			if err := writeText(w, err, o.HTML); err != nil {
				return err
			}
		}
		return iw.Close()
	}

	var buf bytes.Buffer
	switch {
	case len(o.Attachments) == 0 && o.HTML == "":
		h.SetContentType("text/plain", map[string]string{"charset": "utf-8"})
		w, err := mail.CreateSingleInlineWriter(&buf, h)
		if err := writeText(w, err, o.Text); err != nil {
			return nil, err
		}
	case len(o.Attachments) == 0:
		iw, err := mail.CreateInlineWriter(&buf, h)
		if err != nil {
			return nil, err
		}
		if err := writeTexts(iw); err != nil {
			return nil, err
		}
	default:
		mw, err := mail.CreateWriter(&buf, h)
		if err != nil {
			return nil, err
		}
		iw, err := mw.CreateInline()
		if err != nil {
			return nil, err
		}
		if err := writeTexts(iw); err != nil {
			return nil, err
		}
		for _, a := range o.Attachments {
			var ah mail.AttachmentHeader
			mediaType := a.Type
			if mediaType == "" {
				mediaType = mime.TypeByExtension(path.Ext(a.Filename))
			}
			if mediaType == "" {
				mediaType = "application/octet-stream"
			}
			if base, _, err := mime.ParseMediaType(mediaType); err == nil {
				mediaType = base
			} else {
				mediaType = "application/octet-stream"
			}
			ah.SetContentType(mediaType, a.Params)
			ah.SetFilename(a.Filename)
			w, err := mw.CreateAttachment(ah)
			if err != nil {
				return nil, err
			}
			if _, err := w.Write(a.Data); err != nil {
				return nil, err
			}
			if err := w.Close(); err != nil {
				return nil, err
			}
		}
		if err := mw.Close(); err != nil {
			return nil, err
		}
	}
	return buf.Bytes(), nil
}

// --- answering and passing on ---------------------------------------------------------

func hasPrefixFold(s string, prefixes ...string) bool {
	lower := strings.ToLower(strings.TrimSpace(s))
	for _, p := range prefixes {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	return false
}

// baseSubject is a subject without what answers and forwards put in front.
func baseSubject(subject string) string {
	subject = strings.TrimSpace(subject)
	for hasPrefixFold(subject, "re:", "aw:", "sv:", "fwd:", "fw:", "wg:") {
		subject = strings.TrimSpace(subject[strings.Index(subject, ":")+1:])
	}
	return subject
}

func replySubject(subject string) string {
	if hasPrefixFold(subject, "re:", "aw:", "sv:") {
		return subject
	}
	return "Re: " + subject
}

func forwardSubject(subject string) string {
	if hasPrefixFold(subject, "fwd:", "fw:", "wg:") {
		return subject
	}
	return "Fwd: " + subject
}

func (p *parsedMail) sentAt() string {
	if t, err := p.Header.Date(); err == nil && !t.IsZero() {
		return t.Format("Mon, 2 Jan 2006 at 15:04 -0700")
	}
	return p.Header.Get("Date")
}

// quoted is the text of a message as it goes under an answer.
func (p *parsedMail) quoted() string {
	who := "the sender"
	if from := p.addresses("From"); len(from) > 0 {
		who = formatAddress(from[0])
	}
	var b strings.Builder
	fmt.Fprintf(&b, "On %s, %s wrote:\n", p.sentAt(), who)
	for _, line := range strings.Split(p.body(), "\n") {
		b.WriteString(strings.TrimRight("> "+line, " ") + "\n")
	}
	return b.String()
}

// forwarded is the text of a message as it goes under a note to somebody else.
func (p *parsedMail) forwarded() string {
	var b strings.Builder
	b.WriteString("---------- Forwarded message ----------\n")
	for _, key := range []string{"From", "To", "Cc"} {
		if list := p.addresses(key); len(list) > 0 {
			fmt.Fprintf(&b, "%s: %s\n", key, strings.Join(formatAddresses(list), ", "))
		}
	}
	fmt.Fprintf(&b, "Date: %s\nSubject: %s\n\n%s\n", p.sentAt(), p.subject(), p.body())
	return b.String()
}

// replyTo works out who an answer goes to. own are the addresses of the
// account, which do not get their own answer.
func (p *parsedMail) replyTo(own []string, all bool) (to, cc []*mail.Address) {
	mine := map[string]bool{}
	for _, a := range own {
		mine[strings.ToLower(a)] = true
	}
	seen := map[string]bool{}
	add := func(dst *[]*mail.Address, list []*mail.Address, skipOwn bool) {
		for _, a := range list {
			key := strings.ToLower(a.Address)
			if seen[key] || (skipOwn && mine[key]) {
				continue
			}
			seen[key] = true
			*dst = append(*dst, a)
		}
	}

	sender := p.addresses("Reply-To")
	if len(sender) == 0 {
		sender = p.addresses("From")
	}
	fromMe := len(sender) > 0 && mine[strings.ToLower(sender[0].Address)]
	if fromMe {
		// An answer to one's own message goes to the people it went to.
		add(&to, p.addresses("To"), false)
	} else {
		add(&to, sender, false)
	}
	if all {
		if !fromMe {
			add(&to, p.addresses("To"), true)
		}
		add(&cc, p.addresses("Cc"), true)
	}
	return to, cc
}

// thread is what an answer carries so that mail clients can file it with
// the message it answers.
func (p *parsedMail) thread() (inReplyTo string, references []string) {
	id := p.messageID()
	references, _ = p.Header.MsgIDList("References")
	if len(references) == 0 {
		references, _ = p.Header.MsgIDList("In-Reply-To")
	}
	if id != "" {
		references = append(references, id)
	}
	return id, references
}
