package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/emersion/go-message/mail"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Leaving a mailing list. A list says how in the List-Unsubscribe header of
// its messages: a web address that takes a request without anybody looking
// at a page (RFC 8058, "one click"), an address to write to, or a page for
// a person to open. The first two are done here, the way mail programs do
// it behind their unsubscribe button.

// notPublic are networks that IsPrivate and its like do not cover and that
// are not the internet either.
var notPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // shared by providers
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), // test networks
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"), // IPv4 by another name
	netip.MustParsePrefix("64:ff9b:1::/48"),
}

// publicAddress says whether an address is out on the internet, as opposed
// to the container, the home network or the machine itself.
func publicAddress(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	for _, p := range notPublic {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// errNotPublic is for a web address from a message that leads into the
// network mailbridge runs in.
var errNotPublic = errors.New("the address is not on the internet")

// publicClient makes requests to the internet only. The web address of an
// unsubscribe request comes out of a message, so anybody can write it:
// without this, a message could make mailbridge call devices on the home
// network. The check is on the address a connection really goes to, so a
// name that resolves to an inside address does not get past it.
func publicClient() *http.Client {
	dialer := &net.Dialer{
		Timeout: 10 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil || !publicAddress(ap.Addr()) {
				return errNotPublic
			}
			return nil
		},
	}
	return &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			// No proxy: one would do the connecting, and the check with it.
			Proxy:                 nil,
			DialContext:           dialer.DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 15 * time.Second,
			DisableKeepAlives:     true,
		},
		// A request that is sent elsewhere is not followed there: the answer
		// says where it points.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// oneClick sends the request that unsubscribes without a page, and returns
// the status of the answer and where it points, if anywhere.
func oneClick(ctx context.Context, client *http.Client, link string) (int, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, link, strings.NewReader("List-Unsubscribe=One-Click"))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "mailbridge")
	res, err := client.Do(req)
	if err != nil {
		if errors.Is(err, errNotPublic) {
			return 0, "", errNotPublic
		}
		return 0, "", err
	}
	defer func() { _ = res.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
	return res.StatusCode, res.Header.Get("Location"), nil
}

var angled = regexp.MustCompile(`<([^<>]+)>`)

// unsubscribeWays reads what a message says about leaving its list.
func unsubscribeWays(p *parsedMail) (post, mailto, page string) {
	once := strings.Contains(strings.ToLower(p.Header.Get("List-Unsubscribe-Post")), "list-unsubscribe=one-click")
	for _, m := range angled.FindAllStringSubmatch(p.Header.Get("List-Unsubscribe"), -1) {
		// Long addresses are folded over several lines.
		link := strings.Join(strings.Fields(m[1]), "")
		switch lower := strings.ToLower(link); {
		case strings.HasPrefix(lower, "mailto:"):
			if mailto == "" {
				mailto = link
			}
		case strings.HasPrefix(lower, "https://"):
			if once && post == "" {
				post = link
			}
			if page == "" {
				page = link
			}
		case strings.HasPrefix(lower, "http://"):
			if page == "" {
				page = link
			}
		}
	}
	return post, mailto, page
}

// parseMailto takes a mailto link apart.
func parseMailto(link string) (to []*mail.Address, subject, body string, err error) {
	rest := link[len("mailto:"):]
	addresses, query, _ := strings.Cut(rest, "?")
	if addresses, err = url.PathUnescape(addresses); err != nil {
		return nil, "", "", err
	}
	if to, err = mail.ParseAddressList(addresses); err != nil || len(to) == 0 {
		return nil, "", "", fmt.Errorf("%q is not an address", addresses)
	}
	for _, pair := range strings.Split(query, "&") {
		key, value, _ := strings.Cut(pair, "=")
		if value, err = url.PathUnescape(value); err != nil {
			continue
		}
		switch strings.ToLower(key) {
		case "subject":
			subject = value
		case "body":
			body = value
		}
	}
	return to, subject, body, nil
}

func (t *mailTools) unsubscribe(ctx context.Context, in messageRef) (*mcp.CallToolResult, error) {
	var text string
	err := t.with(ctx, in.Account, func(ctx context.Context, mc *mailConn, login mailLogin) error {
		folder, err := mc.find(in.Folder)
		if err != nil {
			return err
		}
		_, raw, err := mc.fetch(folder.Name, in.UID)
		if err != nil {
			return err
		}
		p, err := parseMail(raw)
		if err != nil {
			return err
		}
		sender := "the sender"
		if from := p.addresses("From"); len(from) > 0 {
			sender = from[0].Address
		}
		post, mailto, page := unsubscribeWays(p)
		if post == "" && mailto == "" && page == "" {
			return fmt.Errorf("this message of %s does not say how to unsubscribe: it has no List-Unsubscribe header. There may be a link in its text for a person to open", sender)
		}

		// Why the request without a page did not work, if it was tried.
		problem := ""
		if post != "" {
			host := post
			if u, err := url.Parse(post); err == nil {
				host = u.Host
			}
			status, location, err := t.store.oneClick(ctx, post)
			switch {
			case errors.Is(err, errNotPublic):
				problem = fmt.Sprintf("The web address the message gives for it, at %s, is not on the internet, so no request was sent there.", host)
			case err != nil:
				problem = fmt.Sprintf("The request to %s failed: %v.", host, err)
			case status >= 200 && status < 300:
				log.Printf("MCP: %s: unsubscribed from %s with a request to %s", login.Login, sender, host)
				text = fmt.Sprintf("Unsubscribed from %s: %s took the request. Mail that was on its way can still arrive.", sender, host)
				return nil
			case status >= 300 && status < 400:
				log.Printf("MCP: %s: asked %s to unsubscribe from %s", login.Login, host, sender)
				text = fmt.Sprintf("Asked %s to unsubscribe from %s. It answered by pointing to a page, which mostly means it is done; the page may also ask to confirm: %s", host, sender, firstOf(location, page))
				return nil
			default:
				problem = fmt.Sprintf("%s refused the request (it answered %d).", host, status)
			}
		}

		if mailto != "" {
			to, subject, body, err := parseMailto(mailto)
			switch {
			case err != nil:
				problem = strings.TrimSpace(problem + " The address to write to cannot be read: " + mailto)
			case len(to) > 3 || len(subject) > 300 || len(body) > 2000:
				// The message decides who is written to and what: more than
				// a request to leave takes is somebody using the user's
				// address for mail of their own.
				problem = strings.TrimSpace(problem + " What the message asks to be sent is more than a request to unsubscribe takes, so nothing was sent.")
			default:
				// Lists know their readers by address: the request comes
				// from the one the message was sent to.
				o := &outgoing{To: to, Subject: firstOf(subject, "unsubscribe"), Text: firstOf(body, "unsubscribe")}
				for _, key := range []string{"To", "Cc", "Delivered-To", "X-Original-To"} {
					for _, a := range p.addresses(key) {
						for _, own := range login.Addresses {
							if o.From == nil && strings.EqualFold(own, a.Address) {
								o.From = &mail.Address{Address: own}
							}
						}
					}
				}
				if o.From == nil {
					o.From = &mail.Address{Address: login.Addresses[0]}
				}
				msg, err := written(o, false)
				if err != nil {
					return err
				}
				if err := t.store.submit(ctx, login, o.From.Address, o.recipients(), msg); err != nil {
					return err
				}
				log.Printf("MCP: %s: wrote to %s to unsubscribe from %s", login.Login, strings.Join(o.recipients(), ", "), sender)
				text = fmt.Sprintf("Wrote to %s from %s to unsubscribe from %s. Lists take a while to act on that, and some answer with a message to confirm.",
					strings.Join(o.recipients(), ", "), o.From.Address, sender)
				if problem != "" {
					text = problem + " " + text
				}
				return nil
			}
		}

		if page != "" {
			text = strings.TrimSpace(fmt.Sprintf("%s %s can only be left on a web page, which is for a person to open: %s", problem, sender, page))
			return nil
		}
		return errors.New(strings.TrimSpace(problem))
	})
	if err != nil {
		return nil, err
	}
	return say("%s", text)
}
