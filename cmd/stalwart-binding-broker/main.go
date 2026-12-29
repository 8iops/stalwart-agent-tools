// The local broker consumes operator projections. It never enrolls users,
// issues credentials, or accepts an identity or provider URL from the caller.
package main

import (
	"bytes"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/8iops/stalwart-agent-tools/internal/broker"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const workloadPath = "/var/run/secrets/tokens/stalwart-binding-broker"
const authorityPath = "/var/run/stalwart-custody/authority.json"
const bindingsPath = "/var/run/stalwart-custody/bindings.json"

type authority struct {
	Issuer, Audience, Owner, Tool, Origin string
	JWKS                                  jose.JSONWebKeySet
}
type grant struct {
	Tenant, Subject string
	Binding         broker.Binding
}
type claims struct {
	jwt.Claims
	Tenant  string   `json:"active_org_ref"`
	Owner   string   `json:"owner_org_ref"`
	Tool    string   `json:"tool_ref"`
	Binding string   `json:"binding_ref"`
	Scopes  []string `json:"scopes"`
}
type request struct {
	ConnectionRef  string   `json:"connectionRef"`
	RequiredScopes []string `json:"requiredScopes"`
}

var uuid = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
var bindingID = regexp.MustCompile("^collaboration://[a-f0-9]{32}$")

func (a authority) verify(token string, input request, now time.Time) (claims, bool) {
	var c claims
	t, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil || len(t.Headers) != 1 || t.Headers[0].KeyID == "" {
		return c, false
	}
	keys := a.JWKS.Key(t.Headers[0].KeyID)
	if len(keys) != 1 {
		return c, false
	}
	key, ok := keys[0].Key.(*rsa.PublicKey)
	if !ok || key.N.BitLen() < 2048 || t.Claims(key, &c) != nil || a.Issuer == "" ||
		c.ValidateWithLeeway(jwt.Expected{Issuer: a.Issuer, Time: now}, 0) != nil ||
		c.IssuedAt == nil || c.Expiry == nil || !c.Expiry.Time().After(now) || c.Expiry.Time().Sub(c.IssuedAt.Time()) > 5*time.Minute ||
		len(c.Audience) != 1 || a.Audience == "" || c.Audience[0] != a.Audience ||
		c.Owner == "" || c.Owner != a.Owner || c.Tool == "" || c.Tool != a.Tool || c.Tenant == "" ||
		c.Subject == "00000000-0000-0000-0000-000000000000" || !uuid.MatchString(c.Subject) || !uuid.MatchString(c.ID) ||
		c.Binding != input.ConnectionRef || !bindingID.MatchString(c.Binding) ||
		len(c.Scopes) == 0 || !subset(input.RequiredScopes, c.Scopes) {
		return c, false
	}
	return c, true
}
func subset(want, available []string) bool {
	seen := map[string]bool{}
	for _, scope := range available {
		if scope == "" || seen[scope] {
			return false
		}
		seen[scope] = true
	}
	for _, scope := range want {
		if !seen[scope] {
			return false
		}
		delete(seen, scope)
	}
	return true
}
func resolve(a authority, c claims, grants []grant, now time.Time) (broker.Binding, bool) {
	var out broker.Binding
	found := false
	for _, g := range grants {
		b := g.Binding
		if g.Tenant != c.Tenant || g.Subject != c.Subject || b.ConnectionRef != c.Binding {
			continue
		}
		if found || b.AccountID == "" || b.Origin != a.Origin || !strings.HasPrefix(a.Origin, "https://") || !b.ExpiresAt.After(now) || b.Credentials().Validate() != nil || !subset(c.Scopes, b.Scopes) {
			return broker.Binding{}, false
		}
		out = b
		out.Scopes = c.Scopes
		if c.Expiry.Time().Before(b.ExpiresAt) {
			out.ExpiresAt = c.Expiry.Time()
		}
		found = true
	}
	return out, found
}

type handler struct{ read func(string) ([]byte, error) }

func decode(r io.Reader, dst any) bool {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	return dec.Decode(dst) == nil && dec.Decode(new(any)) == io.EOF
}
func (h handler) load(file string, dst any) bool {
	raw, err := h.read(file)
	return err == nil && decode(bytes.NewReader(raw), dst)
}
func (h handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	deny := func() { http.Error(w, "denied", http.StatusForbidden) }
	if r.Method != http.MethodPost || r.URL.RequestURI() != "/v1/collaboration/resolve" || len(r.Header.Values("Authorization")) != 1 || len(r.Header.Values("X-RE8CH-Invocation")) != 1 {
		deny()
		return
	}
	// The only HTTP listener is loopback. Both containers mount the exact
	// same short-lived, pod-bound, audience-specific projected token.
	raw, err := h.read(workloadPath)
	workload := strings.TrimSpace(string(raw))
	token, ok := strings.CutPrefix(r.Header.Get("X-RE8CH-Invocation"), "Bearer ")
	if err != nil || workload == "" || subtle.ConstantTimeCompare([]byte("Bearer "+workload), []byte(r.Header.Get("Authorization"))) != 1 || !ok || len(token) > 8192 {
		deny()
		return
	}
	var req request
	var a authority
	if !decode(http.MaxBytesReader(w, r.Body, 16<<10), &req) || !h.load(authorityPath, &a) {
		deny()
		return
	}
	now := time.Now()
	c, ok := a.verify(token, req, now)
	var grants []grant
	if !ok || !h.load(bindingsPath, &grants) {
		deny()
		return
	}
	b, ok := resolve(a, c, grants, now)
	if !ok {
		deny()
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(b)
}
func main() {
	server := http.Server{Addr: "127.0.0.1:18748", Handler: handler{os.ReadFile}, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, MaxHeaderBytes: 32 << 10}
	log.Fatal(server.ListenAndServe())
}
