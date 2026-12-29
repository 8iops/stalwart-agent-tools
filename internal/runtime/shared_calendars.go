package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/8iops/stalwart-agent-tools/internal/broker"
	"github.com/8iops/stalwart-agent-tools/internal/groupware"
)

const handlePrefix = "shared-"

var errCalendar = errors.New("calendar unavailable")

func handle(b broker.Binding, t broker.SharedCalendar) string {
	return handlePrefix + fingerprint("calendar", b.Origin, b.ConnectionRef, b.AccountID, t.AccountID, t.CalendarID)
}

func calendarProjection(b broker.Binding, id string) (projection, error) {
	p := projection{Account: b.AccountID, Origin: b.Origin, Kind: "Calendar", Capability: groupware.CalendarCapability, ID: id}
	if id == "" || b.AccountID == "" || b.ConnectionRef == "" {
		return projection{}, errCalendar
	}
	if len(b.SharedCalendars) == 0 {
		if strings.HasPrefix(id, handlePrefix) {
			return projection{}, errCalendar
		}
		return p, nil
	}
	hits := 0
	for _, t := range b.SharedCalendars {
		if t.AccountID == "" || t.AccountID == b.AccountID || t.CalendarID == "" {
			return projection{}, errCalendar
		}
		if handle(b, t) == id {
			hits++
			p.Account = t.AccountID
			p.ID = t.CalendarID
		}
	}
	if hits != 1 {
		return projection{}, errCalendar
	}
	return p, nil
}

// Query exactly the approved resources, with the caller's own credentials.
// Never enumerate another account's calendars, ACL, or events.
func sharedList(ctx context.Context, c groupware.Caller, b broker.Binding) ([]object, error) {
	items := []object{}
	for _, t := range b.SharedCalendars {
		id := handle(b, t)
		p, e := calendarProjection(b, id)
		if e != nil {
			return nil, errCalendar
		}
		args := object{"accountId": p.Account, "ids": []string{p.ID}, "properties": []string{"id", "name", "isSubscribed", "myRights"}}
		raw, e := c.Call(ctx, groupware.CalendarCapability, "Calendar/get", args)
		var r struct {
			AccountID string
			List      []struct {
				ID, Name     string
				IsSubscribed bool
				MyRights     struct{ MayReadItems bool }
			}
		}
		if e != nil || json.Unmarshal(raw, &r) != nil || r.AccountID != p.Account || len(r.List) != 1 || r.List[0].ID != p.ID || !r.List[0].MyRights.MayReadItems {
			return nil, errCalendar
		}
		items = append(items, object{"id": id, "name": r.List[0].Name, "isSubscribed": r.List[0].IsSubscribed})
	}
	return items, nil
}
