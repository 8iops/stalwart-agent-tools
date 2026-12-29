package runtime

import (
	"context"
	"encoding/json"
	"github.com/8iops/stalwart-agent-tools/internal/broker"
	"github.com/8iops/stalwart-agent-tools/internal/groupware"
	"strings"
	"testing"
)

type shareCaller struct {
	t                            *testing.T
	read, subscribed, badAccount bool
	writes                       int
}

func (s *shareCaller) Call(_ context.Context, capability, method string, args any) (json.RawMessage, error) {
	a := args.(object)
	if a["accountId"] != "group-account" || capability != groupware.CalendarCapability {
		s.t.Fatal("wrong authority")
	}
	acct := "group-account"
	if s.badAccount {
		acct = "personal-account"
	}
	result := object{"accountId": acct, "state": "v1"}
	switch method {
	case "Calendar/get":
		ids := a["ids"].([]string)
		if len(ids) != 1 || ids[0] != "project-id" {
			s.t.Fatal("unscoped list")
		}
		v := object{"id": "project-id", "isSubscribed": s.subscribed, "myRights": object{"mayReadItems": s.read}}
		for _, field := range a["properties"].([]string) {
			if field == "name" {
				v["name"] = "Projects"
			}
		}
		result["list"] = []object{v}
	case "Calendar/set":
		patch := a["update"].(object)
		if a["ifInState"] != "v1" || len(patch) != 1 || len(patch["project-id"].(object)) != 1 || patch["project-id"].(object)["isSubscribed"] != true {
			s.t.Fatal("bad update")
		}
		s.writes++
		s.subscribed = true
		result["updated"] = object{"project-id": nil}
	default:
		s.t.Fatal(method)
	}
	return json.Marshal(result)
}
func TestSharedCalendarIsolation(t *testing.T) {
	b := broker.Binding{AccountID: "caller", ConnectionRef: "ref", Origin: "https://mail.example", SharedCalendars: []broker.SharedCalendar{{AccountID: "group-account", CalendarID: "project-id"}}}
	c := &shareCaller{t: t, read: true}
	items, err := sharedList(t.Context(), c, b)
	if err != nil || len(items) != 1 || items[0]["name"] != "Projects" {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(items)
	if strings.Contains(string(raw), "group-account") || strings.Contains(string(raw), "project-id") {
		t.Fatal("leaked internal IDs")
	}
	id := items[0]["id"].(string)
	for _, invalid := range []string{"project-id", "group-account", "local", ""} {
		if _, e := calendarProjection(b, invalid); e == nil {
			t.Fatal(invalid)
		}
	}
	another := b
	another.ConnectionRef = "other"
	if _, e := calendarProjection(another, id); e == nil {
		t.Fatal("cross-binding handle")
	}
	p, e := calendarProjection(b, id)
	if e != nil {
		t.Fatal(e)
	}
	srv := new(Server)
	in := ChangeInput{ConnectionRef: "ref", IdempotencyKey: "key"}
	preview, e := srv.project(t.Context(), c, p, in)
	if e != nil || c.writes != 0 {
		t.Fatal(e)
	}
	in.Apply = true
	in.PlanHash = preview["planHash"].(string)
	in.ExpectedState = preview["expectedState"].(string)
	c.read = false
	if _, e = srv.project(t.Context(), c, p, in); e == nil || c.writes != 0 {
		t.Fatal("lost ACL")
	}
	c.read = true
	out, e := srv.project(t.Context(), c, p, in)
	if e != nil || out["verified"] != true || c.writes != 1 {
		t.Fatal(e)
	}
	c.badAccount = true
	if _, e := sharedList(t.Context(), c, b); e == nil {
		t.Fatal("accepted mismatched account")
	}
	b.SharedCalendars = nil
	if _, e := calendarProjection(b, id); e == nil {
		t.Fatal("accepted revoked handle")
	}
}
