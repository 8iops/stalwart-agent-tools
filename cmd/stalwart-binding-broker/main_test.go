package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/8iops/stalwart-agent-tools/internal/broker"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func TestResolver(t *testing.T) {
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	signer, e := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, new(jose.SignerOptions).WithHeader("kid", "current"))
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	a := authority{Issuer: "https://issuer.example", Audience: "mcp.example", Owner: "publisher", Tool: "tool://publisher/directory", Origin: "https://provider.example", JWKS: jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "current"}}}}
	c := claims{Claims: jwt.Claims{Subject: "00000000-0000-0000-0000-000000000001", ID: "00000000-0000-0000-0000-000000000002", IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(time.Minute)), Issuer: a.Issuer, Audience: jwt.Audience{a.Audience}}, Tenant: "consumer", Owner: a.Owner, Tool: a.Tool, Binding: "collaboration://" + strings.Repeat("a", 32), Scopes: []string{"contacts.read", "contacts.write"}}
	grant1 := grant{Tenant: c.Tenant, Subject: c.Subject, Binding: broker.Binding{ConnectionRef: c.Binding, AccountID: "x", Origin: a.Origin, BearerToken: "provider-example", ExpiresAt: now.Add(time.Hour), Scopes: []string{"contacts.read", "contacts.write", "calendar.read", "calendar.subscribe"}}}
	enc := func(x any) []byte {
		b, err := json.Marshal(x)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	files := map[string][]byte{workloadPath: []byte("pod-example"), authorityPath: enc(a), bindingsPath: enc([]grant{grant1})}
	h := handler{func(name string) ([]byte, error) {
		b, ok := files[name]
		if !ok {
			return nil, os.ErrNotExist
		}
		return b, nil
	}}
	call := func(x claims, workload string, expected int) {
		t.Helper()
		token, e := jwt.Signed(signer).Claims(x).Serialize()
		if e != nil {
			t.Fatal(e)
		}
		req := httptest.NewRequest(http.MethodPost, "/v1/collaboration/resolve", bytes.NewReader(enc(request{c.Binding, c.Scopes})))
		req.Header.Set("Authorization", "Bearer "+workload)
		req.Header.Set("X-RE8CH-Invocation", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != expected || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("unexpected response %d", w.Code)
		}
		if expected != 200 {
			if strings.Contains(w.Body.String(), "provider-example") {
				t.Fatal("denial exposed credentials")
			}
			return
		}
		var b broker.Binding
		if json.Unmarshal(w.Body.Bytes(), &b) != nil || b.BearerToken != "provider-example" || b.AccountID != "x" || b.ExpiresAt.After(x.Expiry.Time()) || len(b.Scopes) != len(x.Scopes) {
			t.Fatal("invalid scoped response")
		}
	}
	call(c, "pod-example", 200)
	for _, change := range []func(*claims){
		func(x *claims) { x.Subject = x.ID },
		func(x *claims) { x.Tenant = "other" },
		func(x *claims) { x.Issuer = "wrong" },
		func(x *claims) { x.Audience = jwt.Audience{"other"} },
		func(x *claims) { x.Owner = "other" },
		func(x *claims) { x.Binding += "1" },
		func(x *claims) { x.Tool += "2" },
		func(x *claims) { x.Scopes = []string{"contacts.read"} },
		func(x *claims) { x.Scopes = []string{"contacts.read", "contacts.write", "mail.send"} },
		func(x *claims) { x.Expiry = jwt.NewNumericDate(now.Add(-time.Minute)) },
		func(x *claims) { x.Expiry = jwt.NewNumericDate(now.Add(time.Hour)) },
	} {
		x := c
		change(&x)
		call(x, "pod-example", 403)
	}
	files[workloadPath] = []byte("replacement")
	call(c, "pod-example", 403)
	call(c, "replacement", 200)
	files[bindingsPath] = enc([]grant{grant1, grant1})
	call(c, "replacement", 403)
	files[bindingsPath] = []byte("[]")
	call(c, "replacement", 403)
	files[bindingsPath] = enc([]grant{grant1})
	c.Scopes = []string{"calendar.read", "calendar.subscribe"}
	call(c, "replacement", 200)
	expired := grant1
	expired.Binding.ExpiresAt = now.Add(-time.Minute)
	files[bindingsPath] = enc([]grant{expired})
	call(c, "replacement", 403)
	files[bindingsPath] = enc([]grant{grant1})
	other, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	a.JWKS.Keys[0].Key = &other.PublicKey
	files[authorityPath] = enc(a)
	call(c, "replacement", 403)
	delete(files, authorityPath)
	call(c, "replacement", 403)
}
