package providerauth

import (
	"errors"
	"net/http"
	"strings"
)

const StalwartAppPasswordV1 = "stalwart-app-password-v1"

type Credentials struct {
	BearerToken    string `json:"bearerToken"`
	Username       string `json:"username"`
	Password       string `json:"password"`
	CredentialType string `json:"credentialType"`
}

func (c Credentials) Validate() error {
	if c.BearerToken != "" && c.Username == "" && c.Password == "" && c.CredentialType == "" && !strings.ContainsAny(c.BearerToken, "\r\n") {
		return nil
	}
	if c.BearerToken == "" && c.CredentialType == StalwartAppPasswordV1 && c.Username != "" && !strings.ContainsAny(c.Username, "\r\n") && strings.HasPrefix(c.Password, "app_") && !strings.ContainsAny(c.Password, "\r\n") {
		return nil
	}
	return errors.New("provider authentication mismatch")
}

func (c Credentials) Apply(request *http.Request) {
	if c.BearerToken != "" {
		request.Header.Set("Authorization", "Bearer "+c.BearerToken)
		return
	}
	request.SetBasicAuth(c.Username, c.Password)
}
