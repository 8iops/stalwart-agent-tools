package providerauth

import (
	"net/http"
	"testing"
)

func TestCredentialsAcceptExactlyOneReviewedMode(t *testing.T) {
	valid := []Credentials{
		{BearerToken: "provider-token"},
		{CredentialType: StalwartAppPasswordV1, Username: "aurora@re8ch.com", Password: "app_secret"},
	}
	for _, credentials := range valid {
		if err := credentials.Validate(); err != nil {
			t.Fatalf("valid credentials rejected: %v", err)
		}
	}
	invalid := []Credentials{
		{},
		{BearerToken: "provider-token", CredentialType: StalwartAppPasswordV1, Username: "aurora@re8ch.com", Password: "app_secret"},
		{Username: "aurora@re8ch.com", Password: "app_secret"},
		{CredentialType: StalwartAppPasswordV1, Username: "aurora@re8ch.com", Password: "primary-password"},
		{CredentialType: "unknown", Username: "aurora@re8ch.com", Password: "app_secret"},
	}
	for _, credentials := range invalid {
		if err := credentials.Validate(); err == nil {
			t.Fatalf("invalid credentials accepted: %#v", credentials)
		}
	}
}

func TestCredentialsApplyReviewedAuthorization(t *testing.T) {
	request, _ := http.NewRequest(http.MethodGet, "https://mail.example", nil)
	Credentials{BearerToken: "provider-token"}.Apply(request)
	if request.Header.Get("Authorization") != "Bearer provider-token" {
		t.Fatal("bearer authentication was not applied")
	}
	request, _ = http.NewRequest(http.MethodGet, "https://mail.example", nil)
	Credentials{CredentialType: StalwartAppPasswordV1, Username: "aurora@re8ch.com", Password: "app_secret"}.Apply(request)
	username, password, ok := request.BasicAuth()
	if !ok || username != "aurora@re8ch.com" || password != "app_secret" {
		t.Fatal("application-password authentication was not applied")
	}
}
