package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"
	_ "time/tzdata" // invitations name time zones, and the image has no zone files

	"github.com/emersion/go-ical"
	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-message/mail"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Invitations to meetings come as mail with a calendar file in it, and are
// answered with mail that carries one too (iMIP, RFC 6047). Reading and
// answering them is mail, which is all that is done here: Proton Calendar
// is out of reach of bridge, so nothing is entered in a calendar.

// invitation finds the calendar file of a message, if it has one.
func (p *parsedMail) invitation() (*ical.Calendar, error) {
	for _, part := range p.Parts {
		name := strings.ToLower(part.Filename)
		if part.Type != "text/calendar" && part.Type != "application/ics" && !strings.HasSuffix(name, ".ics") {
			continue
		}
		cal, err := ical.NewDecoder(bytes.NewReader(part.Data)).Decode()
		if err != nil {
			return nil, fmt.Errorf("the calendar file in this message cannot be read: %w", err)
		}
		if len(cal.Events()) > 0 {
			return cal, nil
		}
	}
	return nil, nil
}

func (p *parsedMail) hasInvitation() bool {
	for _, part := range p.Parts {
		if part.Type == "text/calendar" || part.Type == "application/ics" || strings.HasSuffix(strings.ToLower(part.Filename), ".ics") {
			return true
		}
	}
	return false
}

func propText(props ical.Props, name string) string {
	prop := props.Get(name)
	if prop == nil {
		return ""
	}
	if text, err := prop.Text(); err == nil {
		return strings.TrimSpace(text)
	}
	return strings.TrimSpace(prop.Value)
}

// calendarAddress is the mail address in a property that names a person.
func calendarAddress(prop *ical.Prop) string {
	value := strings.TrimSpace(prop.Value)
	if len(value) >= 7 && strings.EqualFold(value[:7], "mailto:") {
		value = value[7:]
	}
	return strings.TrimSpace(value)
}

func calendarPerson(prop *ical.Prop) string {
	address, name := calendarAddress(prop), strings.TrimSpace(prop.Params.Get(ical.ParamCommonName))
	if name == "" || strings.EqualFold(name, address) {
		return address
	}
	return name + " <" + address + ">"
}

// calendarTime writes out when something is, in the zone the invitation
// gives it in.
func calendarTime(prop *ical.Prop) string {
	if prop == nil {
		return ""
	}
	if prop.ValueType() == ical.ValueDate || (len(prop.Value) == 8 && !strings.Contains(prop.Value, "T")) {
		if t, err := time.Parse("20060102", prop.Value); err == nil {
			return t.Format("Mon 2 Jan 2006") + " (all day)"
		}
		return prop.Value
	}
	zone := prop.Params.Get(ical.ParamTimezoneID)
	switch t, err := prop.DateTime(time.UTC); {
	case err != nil && zone != "":
		// A zone by a name of somebody's own.
		if t, err := time.Parse("20060102T150405", prop.Value); err == nil {
			return t.Format("Mon 2 Jan 2006 15:04") + " in the time zone " + zone
		}
		return prop.Value + " in the time zone " + zone
	case err != nil:
		return prop.Value
	case zone != "":
		return t.Format("Mon 2 Jan 2006 15:04") + " " + zone + " (" + t.UTC().Format("15:04") + " UTC)"
	case strings.HasSuffix(prop.Value, "Z"):
		return t.Format("Mon 2 Jan 2006 15:04") + " UTC"
	default:
		return t.Format("Mon 2 Jan 2006 15:04") + " (no time zone given)"
	}
}

func partStatus(status string) string {
	switch strings.ToUpper(status) {
	case "ACCEPTED":
		return "accepted"
	case "DECLINED":
		return "declined"
	case "TENTATIVE":
		return "maybe"
	case "DELEGATED":
		return "passed on to somebody else"
	}
	return "no answer yet"
}

// attendeeOf finds the line of an event that names one of the addresses.
func attendeeOf(event *ical.Component, addresses []string) *ical.Prop {
	for i, prop := range event.Props.Values(ical.PropAttendee) {
		for _, a := range addresses {
			if strings.EqualFold(calendarAddress(&prop), a) {
				return &event.Props.Values(ical.PropAttendee)[i]
			}
		}
	}
	return nil
}

func (t *mailTools) getInvitation(ctx context.Context, in messageRef) (*mcp.CallToolResult, error) {
	var text string
	err := t.with(ctx, in.Account, func(_ context.Context, mc *mailConn, login mailLogin) error {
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
		cal, err := p.invitation()
		if err != nil {
			return err
		}
		if cal == nil {
			return errors.New("this message has no invitation in it: there is no calendar file among its parts")
		}

		var b strings.Builder
		method := strings.ToUpper(propText(cal.Props, ical.PropMethod))
		switch method {
		case "REQUEST":
			b.WriteString("An invitation, which respond_to_invitation can answer.\n")
		case "CANCEL":
			b.WriteString("A cancellation: the organizer called this off. There is nothing to answer.\n")
		case "REPLY":
			b.WriteString("An answer of somebody who was invited.\n")
		case "COUNTER":
			b.WriteString("A proposal for another time by somebody who was invited.\n")
		default:
			b.WriteString("A calendar entry that was sent along, not an invitation that asks for an answer.\n")
		}
		events := cal.Events()
		for i, event := range events {
			if len(events) > 1 {
				fmt.Fprintf(&b, "\nEntry %d of %d", i+1, len(events))
				if event.Props.Get(ical.PropRecurrenceID) != nil {
					fmt.Fprintf(&b, " (one date of the series, the one of %s)", calendarTime(event.Props.Get(ical.PropRecurrenceID)))
				}
				b.WriteString(":\n")
			}
			fmt.Fprintf(&b, "What: %s\n", firstOf(propText(event.Props, ical.PropSummary), "(no title)"))
			when := calendarTime(event.Props.Get(ical.PropDateTimeStart))
			if end := calendarTime(event.Props.Get(ical.PropDateTimeEnd)); end != "" {
				when += " to " + end
			} else if d := event.Props.Get(ical.PropDuration); d != nil {
				when += ", for " + strings.ToLower(strings.TrimPrefix(d.Value, "PT"))
			}
			fmt.Fprintf(&b, "When: %s\n", firstOf(when, "(no time given)"))
			if rule := event.Props.Get(ical.PropRecurrenceRule); rule != nil {
				fmt.Fprintf(&b, "Repeats: %s\n", rule.Value)
			}
			if where := propText(event.Props, ical.PropLocation); where != "" {
				fmt.Fprintf(&b, "Where: %s\n", where)
			}
			if status := strings.ToUpper(propText(event.Props, ical.PropStatus)); status == "CANCELLED" {
				b.WriteString("Status: cancelled\n")
			}
			if organizer := event.Props.Get(ical.PropOrganizer); organizer != nil {
				fmt.Fprintf(&b, "Organizer: %s\n", calendarPerson(organizer))
			}
			attendees := event.Props.Values(ical.PropAttendee)
			if len(attendees) > 0 {
				b.WriteString("Invited:\n")
				for j, a := range attendees {
					if j == 40 {
						fmt.Fprintf(&b, "  and %d more\n", len(attendees)-j)
						break
					}
					fmt.Fprintf(&b, "  %s (%s)\n", calendarPerson(&a), partStatus(a.Params.Get(ical.ParamParticipationStatus)))
				}
			}
			if me := attendeeOf(event.Component, login.Addresses); me != nil {
				fmt.Fprintf(&b, "This mailbox is invited as %s, and its answer so far: %s\n", calendarAddress(me), partStatus(me.Params.Get(ical.ParamParticipationStatus)))
			} else if method == "REQUEST" {
				b.WriteString("None of the addresses of this mailbox is among the invited.\n")
			}
			if about := propText(event.Props, ical.PropDescription); about != "" {
				fmt.Fprintf(&b, "Description:\n%s\n", piece(normalizeText(about), 0, 4000))
			}
		}
		text = strings.TrimRight(b.String(), "\n")
		return nil
	})
	if err != nil {
		return nil, err
	}
	return say("%s", text)
}

type respondInput struct {
	messageRef
	Response string `json:"response" jsonschema:"accept, tentative or decline"`
	Comment  string `json:"comment,omitempty" jsonschema:"a note for the organizer, sent with the answer"`
}

func (t *mailTools) respondToInvitation(ctx context.Context, in respondInput) (*mcp.CallToolResult, error) {
	var status, word, title string
	switch strings.ToLower(strings.TrimSpace(in.Response)) {
	case "accept", "accepted", "yes":
		status, word, title = "ACCEPTED", "accepted", "Accepted"
	case "tentative", "maybe":
		status, word, title = "TENTATIVE", "tentatively accepted", "Tentative"
	case "decline", "declined", "no":
		status, word, title = "DECLINED", "declined", "Declined"
	default:
		return nil, fmt.Errorf("response is accept, tentative or decline, not %q", in.Response)
	}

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
		cal, err := p.invitation()
		if err != nil {
			return err
		}
		if cal == nil {
			return errors.New("this message has no invitation in it: there is no calendar file among its parts")
		}
		switch method := strings.ToUpper(propText(cal.Props, ical.PropMethod)); method {
		case "REQUEST":
		case "CANCEL":
			return errors.New("this is a cancellation: the organizer called it off, and there is nothing to answer")
		default:
			return errors.New("this calendar entry does not ask for an answer: it is not an invitation sent by an organizer")
		}

		reply := ical.NewCalendar()
		reply.Props.SetText(ical.PropProductID, "-//mailbridge//EN")
		reply.Props.SetText(ical.PropVersion, "2.0")
		reply.Props.SetText(ical.PropMethod, "REPLY")
		for _, child := range cal.Children {
			// The zones the times are given in go along with them.
			if child.Name == ical.CompTimezone {
				reply.Children = append(reply.Children, child)
			}
		}

		var organizer, me *ical.Prop
		summary, when := "", ""
		for _, event := range cal.Events() {
			attendee := attendeeOf(event.Component, login.Addresses)
			if attendee == nil {
				continue
			}
			if o := event.Props.Get(ical.PropOrganizer); o != nil && organizer == nil {
				organizer = o
			}
			if me == nil {
				me = attendee
				summary = propText(event.Props, ical.PropSummary)
				when = calendarTime(event.Props.Get(ical.PropDateTimeStart))
			}
			answer := ical.NewEvent()
			for _, name := range []string{ical.PropUID, ical.PropSequence, ical.PropRecurrenceID, ical.PropDateTimeStart,
				ical.PropDateTimeEnd, ical.PropDuration, ical.PropSummary, ical.PropOrganizer} {
				if prop := event.Props.Get(name); prop != nil {
					answer.Props.Set(prop)
				}
			}
			answer.Props.SetDateTime(ical.PropDateTimeStamp, time.Now().UTC())
			who := ical.NewProp(ical.PropAttendee)
			who.Value = attendee.Value
			who.Params.Set(ical.ParamParticipationStatus, status)
			if name := attendee.Params.Get(ical.ParamCommonName); name != "" {
				who.Params.Set(ical.ParamCommonName, name)
			}
			answer.Props.Add(who)
			if note := strings.TrimSpace(in.Comment); note != "" {
				answer.Props.SetText(ical.PropComment, note)
			}
			reply.Children = append(reply.Children, answer.Component)
		}
		if me == nil {
			var invited []string
			for _, event := range cal.Events() {
				for _, a := range event.Props.Values(ical.PropAttendee) {
					if len(invited) < 10 {
						invited = append(invited, calendarAddress(&a))
					}
				}
			}
			return fmt.Errorf("none of the addresses of this mailbox is invited, so there is nobody to answer for. Invited are: %s", firstOf(strings.Join(invited, ", "), "nobody"))
		}
		if organizer == nil || !strings.Contains(calendarAddress(organizer), "@") {
			return errors.New("the invitation does not say who organizes it, so there is nobody to send the answer to")
		}
		var file bytes.Buffer
		if err := ical.NewEncoder(&file).Encode(reply); err != nil {
			// A zone that is described in a way that cannot be written out
			// again is left out: calendars know the zones by name.
			var events []*ical.Component
			for _, child := range reply.Children {
				if child.Name != ical.CompTimezone {
					events = append(events, child)
				}
			}
			reply.Children = events
			file.Reset()
			if err := ical.NewEncoder(&file).Encode(reply); err != nil {
				return fmt.Errorf("cannot write the answer: %w", err)
			}
		}

		from := calendarAddress(me)
		for _, own := range login.Addresses {
			if strings.EqualFold(own, from) {
				from = own
			}
		}
		o := &outgoing{
			From:    &mail.Address{Address: from},
			To:      []*mail.Address{{Name: organizer.Params.Get(ical.ParamCommonName), Address: calendarAddress(organizer)}},
			Subject: title + ": " + firstOf(summary, "invitation"),
			Text:    fmt.Sprintf("%s has %s the invitation to %s", from, word, firstOf(summary, "the meeting")),
			Attachments: []mailPart{{Filename: "invite.ics", Type: "text/calendar", Data: file.Bytes(),
				Params: map[string]string{"method": "REPLY", "charset": "utf-8"}}},
		}
		if strings.EqualFold(o.To[0].Name, o.To[0].Address) {
			o.To[0].Name = ""
		}
		if when != "" {
			o.Text += " on " + when
		}
		o.Text += "."
		if note := strings.TrimSpace(in.Comment); note != "" {
			o.Text += "\n\n" + note
		}
		o.InReplyTo, o.References = p.thread()
		msg, err := written(o, false)
		if err != nil {
			return err
		}
		if err := t.store.submit(ctx, login, from, o.recipients(), msg); err != nil {
			return err
		}
		_ = mc.store(folder.Name, []uint32{in.UID}, imap.StoreFlagsAdd, imap.FlagAnswered)
		log.Printf("MCP: %s: answered an invitation of %s (%s)", login.Login, o.To[0].Address, strings.ToLower(title))
		text = fmt.Sprintf("Told %s that %s has %s the invitation to %s. This is the answer by mail only: nothing was entered in Proton Calendar, where the invitation can still be answered as well.",
			o.To[0].Address, from, word, firstOf(summary, "the meeting"))
		return nil
	})
	if err != nil {
		return nil, err
	}
	return say("%s", text)
}
