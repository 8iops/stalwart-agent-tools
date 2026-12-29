package runtime

import (
	"context"
	"encoding/json"
	"github.com/8iops/stalwart-agent-tools/internal/groupware"
	"testing"
)

type projectionFake struct {
	t                       *testing.T
	subscribed, stale, fail bool
	writes                  int
	card                    string
}

func (f *projectionFake) Call(_ context.Context, _ string, m string, a any) (json.RawMessage, error) {
	args := a.(object)
	if args["accountId"] != "a" {
		f.t.Fatal("wrong account")
	}
	state := "s"
	if f.stale {
		state = "s2"
	}
	out := object{"accountId": "a", "state": state}
	switch m {
	case "AddressBook/get":
		out["list"] = []object{{"id": "book", "myRights": object{"mayWrite": true}}}
	case "ContactCard/get":
		if len(args["ids"].([]string)) > 0 {
			out["list"] = []object{{"id": "x", "addressBookIds": object{f.card: true}, "name": object{"full": "Example"}, "emails": object{"work": object{"address": "x@example.org"}}}}
		}
	case "Calendar/get":
		out["list"] = []object{{"id": "x", "myRights": object{"mayReadItems": true}, "isSubscribed": f.subscribed}}
	case "Calendar/set", "ContactCard/set":
		f.writes++
		if args["ifInState"] != "s" {
			f.t.Fatal("missing state guard")
		}
		if m == "Calendar/set" {
			patch := args["update"].(object)["x"].(object)
			if len(patch) != 1 || patch["isSubscribed"] != true {
				f.t.Fatal("unexpected patch")
			}
			f.subscribed = !f.fail
			out["updated"] = object{"x": nil}
		} else {
			obj := args["create"].(object)["card"].(object)
			if obj["addressBookIds"].(object)["book"] != true || obj["uid"] == nil {
				f.t.Fatal("wrong card")
			}
			out["created"] = object{"card": object{"id": "x"}}
		}
	default:
		f.t.Fatal(m)
	}
	return json.Marshal(out)
}
func TestProjection(t *testing.T) {
	calendar := projection{Kind: "Calendar", Capability: groupware.CalendarCapability, Account: "a", ID: "x"}
	contact := projection{Kind: "ContactCard", Capability: groupware.ContactsCapability, Account: "a", Name: "Example", Email: "x@example.org", Book: "book"}
	for _, test := range []struct {
		name   string
		p      projection
		writes int
		fail   bool
	}{
		{"subscribe", calendar, 1, false}, {"noop", calendar, 0, false}, {"stale", calendar, 0, true}, {"badReadBack", calendar, 1, true}, {"create", contact, 1, false}, {"changed", contact, 0, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := new(Server)
			f := &projectionFake{t: t, card: "book", subscribed: test.name == "noop", fail: test.name == "badReadBack"}
			in := ChangeInput{ConnectionRef: "b"}
			p := test.p
			preview, e := s.project(t.Context(), f, p, in)
			if e != nil || f.writes != 0 {
				t.Fatal(e)
			}
			in.Apply = true
			in.ExpectedState = preview["expectedState"].(string)
			in.PlanHash = preview["planHash"].(string)
			in.IdempotencyKey = "job"
			f.stale = test.name == "stale"
			if test.name == "changed" {
				p.Email = "changed@example.org"
			}
			for range 2 {
				result, e := s.project(t.Context(), f, p, in)
				if (e != nil) != test.fail || !test.fail && result["verified"] != true || f.writes != test.writes {
					t.Fatal(e, result, f.writes)
				}
			}
		})
	}
	contact.ID = "x"
	if _, e := new(Server).project(t.Context(), &projectionFake{t: t, card: "other"}, contact, ChangeInput{}); e == nil {
		t.Fatal("accepted different book")
	}
}
