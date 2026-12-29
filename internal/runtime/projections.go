package runtime

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/8iops/stalwart-agent-tools/internal/groupware"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"net/mail"
	"strings"
)

type ChangeInput struct {
	ConnectionRef  string `json:"connectionRef"`
	Apply          bool   `json:"apply,omitempty"`
	ExpectedState  string `json:"expectedState,omitempty"`
	PlanHash       string `json:"planHash,omitempty"`
	IdempotencyKey string `json:"idempotencyKey,omitempty"`
}
type contactInput struct {
	ChangeInput
	AddressBookID string `json:"addressBookId"`
	ContactID     string `json:"contactId,omitempty"`
	FullName      string `json:"fullName"`
	Email         string `json:"email"`
}
type subscriptionInput struct {
	ChangeInput
	CalendarID string `json:"calendarId"`
}
type projection struct {
	Account, Origin, Kind, Capability, ID, Book, Name, Email string
}
type object map[string]any
type resource struct {
	ID             string
	MyRights       struct{ MayReadItems, MayWrite bool }
	IsSubscribed   bool
	AddressBookIDs map[string]bool
	Name           *struct{ Full string }
	Emails         map[string]struct{ Address string }
}

func (s *Server) contactsWrite(ctx context.Context, _ *mcp.CallToolRequest, in contactInput) (*mcp.CallToolResult, any, error) {
	addr, e := mail.ParseAddress(in.Email)
	if e != nil || addr.Address != in.Email || strings.TrimSpace(in.FullName) == "" || in.AddressBookID == "" {
		return nil, nil, errors.New("business name, email and addressBookId required")
	}
	b, c, e := s.jmap(ctx, in.ConnectionRef, "contacts.read", "contacts.write")
	if e != nil {
		return nil, nil, e
	}
	p := projection{Account: b.AccountID, Origin: b.Origin, Kind: "ContactCard", Capability: groupware.ContactsCapability, ID: in.ContactID, Book: in.AddressBookID, Name: in.FullName, Email: in.Email}
	out, e := s.project(ctx, c, p, in.ChangeInput)
	return nil, out, e
}
func (s *Server) calendarSubscribe(ctx context.Context, _ *mcp.CallToolRequest, in subscriptionInput) (*mcp.CallToolResult, any, error) {
	if in.CalendarID == "" {
		return nil, nil, errors.New("calendarId required")
	}
	b, c, e := s.jmap(ctx, in.ConnectionRef, "calendar.read", "calendar.subscribe")
	if e != nil {
		return nil, nil, e
	}
	p, e := calendarProjection(b, in.CalendarID)
	if e != nil {
		return nil, nil, e
	}
	out, e := s.project(ctx, c, p, in.ChangeInput)
	if e == nil && len(b.SharedCalendars) > 0 {
		out["id"] = in.CalendarID
	}
	return nil, out, e
}
func (p projection) get(ctx context.Context, c groupware.Caller, kind, id string) (resource, string, error) {
	ids := []string{}
	if id != "" {
		ids = append(ids, id)
	}
	args := object{"accountId": p.Account, "ids": ids}
	if kind == "Calendar" {
		args["properties"] = []string{"id", "myRights", "isSubscribed"}
	} else if kind == "AddressBook" {
		args["properties"] = []string{"id", "myRights"}
	} else if kind == "ContactCard" {
		args["properties"] = []string{"id", "addressBookIds", "name", "emails"}
	}
	raw, e := c.Call(ctx, p.Capability, kind+"/get", args)
	if e != nil {
		return resource{}, "", e
	}
	var r struct {
		AccountID, State string
		List             []resource
	}
	if json.Unmarshal(raw, &r) != nil || r.AccountID != p.Account || r.State == "" || len(r.List) != len(ids) || id != "" && r.List[0].ID != id {
		return resource{}, "", errors.New("resource inaccessible or state unavailable")
	}
	if id == "" {
		return resource{}, r.State, nil
	}
	return r.List[0], r.State, nil
}
func (p projection) matches(r resource) bool {
	if p.Kind == "Calendar" {
		return r.IsSubscribed
	}
	return len(r.AddressBookIDs) == 1 && r.AddressBookIDs[p.Book] && r.Name != nil && r.Name.Full == p.Name && r.Emails["work"].Address == p.Email
}
func fingerprint(parts ...any) string {
	b, _ := json.Marshal(parts)
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

type receipt struct{ Hash, ID string }

func (s *Server) project(ctx context.Context, c groupware.Caller, p projection, in ChangeInput) (object, error) {
	key := fingerprint(in.ConnectionRef, p.Account, p.Origin, in.IdempotencyKey)
	if in.Apply {
		if strings.TrimSpace(in.IdempotencyKey) == "" || in.ExpectedState == "" || in.PlanHash != fingerprint(in.ConnectionRef, p, in.ExpectedState) {
			return nil, errors.New("repeat preview inputs with planHash, expectedState and idempotencyKey")
		}
		if v, ok := s.projectionWrites.Load(key); ok {
			result := v.(receipt)
			if result.Hash != in.PlanHash || result.ID == "" {
				return nil, errors.New("key conflict or outcome unknown; reconcile before retry")
			}
			return object{"id": result.ID, "verified": true, "replayed": true}, nil
		}
	}
	if p.Kind == "ContactCard" {
		book, _, e := p.get(ctx, c, "AddressBook", p.Book)
		if e != nil {
			return nil, e
		}
		if !book.MyRights.MayWrite {
			return nil, errors.New("address book is not writable")
		}
	}
	current, state, e := p.get(ctx, c, p.Kind, p.ID)
	if e != nil {
		return nil, e
	}
	if p.Kind == "Calendar" && !current.MyRights.MayReadItems {
		return nil, errors.New("calendar not readable")
	}
	if p.Kind == "ContactCard" && p.ID != "" && (len(current.AddressBookIDs) != 1 || !current.AddressBookIDs[p.Book]) {
		return nil, errors.New("contact outside selected address book")
	}
	if !in.Apply {
		return object{"id": p.ID, "expectedState": state, "planHash": fingerprint(in.ConnectionRef, p, state), "noOp": p.matches(current)}, nil
	}
	if state != in.ExpectedState {
		return nil, errors.New("state changed; preview again")
	}
	if _, busy := s.projectionWrites.LoadOrStore(key, receipt{Hash: in.PlanHash}); busy {
		return nil, errors.New("request already submitted")
	}
	id := p.ID
	if !p.matches(current) {
		id, e = p.submit(ctx, c, current, state)
		if e != nil {
			return nil, e
		}
		actual, _, err := p.get(ctx, c, p.Kind, id)
		if err != nil || !p.matches(actual) {
			return nil, errors.New("write not verified; reconcile before retry")
		}
	}
	s.projectionWrites.Store(key, receipt{in.PlanHash, id})
	return object{"id": id, "verified": true, "noOp": p.matches(current)}, nil
}
func (p projection) submit(ctx context.Context, c groupware.Caller, r resource, state string) (string, error) {
	args := object{"accountId": p.Account, "ifInState": state}
	email := object{"address": p.Email, "contexts": object{"work": true}}
	name := object{"full": p.Name}
	switch {
	case p.Kind == "Calendar":
		args["update"] = object{p.ID: object{"isSubscribed": true}}
	case p.ID == "":
		args["create"] = object{"card": object{"@type": "Card", "version": "1.0", "uid": "urn:re8ch:" + fingerprint(p.Account, p.Book, strings.ToLower(p.Email)), "addressBookIds": object{p.Book: true}, "name": name, "emails": object{"work": email}}}
	default:
		patch := object{}
		if r.Name == nil {
			patch["name"] = name
		} else {
			patch["name/full"] = p.Name
		}
		if r.Emails == nil {
			patch["emails"] = object{"work": email}
		} else if _, exists := r.Emails["work"]; exists {
			patch["emails/work/address"] = p.Email
		} else {
			patch["emails/work"] = email
		}
		args["update"] = object{p.ID: patch}
	}
	raw, e := c.Call(ctx, p.Capability, p.Kind+"/set", args)
	if e != nil {
		return "", e
	}
	var out struct {
		AccountID string
		Created   map[string]resource
		Updated   map[string]json.RawMessage
	}
	if json.Unmarshal(raw, &out) == nil && out.AccountID == p.Account {
		if p.ID == "" && out.Created["card"].ID != "" {
			return out.Created["card"].ID, nil
		}
		if _, ok := out.Updated[p.ID]; p.ID != "" && ok {
			return p.ID, nil
		}
	}
	return "", errors.New("provider did not confirm write; refresh state")
}
