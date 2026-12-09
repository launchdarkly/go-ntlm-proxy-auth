//go:build ntlmproxy

package ntlm

// These tests authenticate against a real NTLM implementation: Squid using Samba's ntlm_auth,
// backed by a Samba AD domain controller. Start it first:
//
//	docker compose -f testdata/ntlm-proxy/compose.yaml up --build --wait
//	go test -tags ntlmproxy -run TestRealProxy -v ./...
//
// NTLM_PROXY_URL and NTLM_TARGET override where the proxy and the destination behind it are.

import (
	"net/url"
	"os"
	"strings"
	"testing"
)

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

func TestRealProxy(t *testing.T) {
	proxy, err := url.Parse(envOr("NTLM_PROXY_URL", "http://127.0.0.1:3128"))
	if err != nil {
		t.Fatal(err)
	}
	// The destination only the proxy can resolve: the compose file's target service.
	target := "http://" + envOr("NTLM_TARGET", "target:8080") + "/"

	cases := []struct {
		name, user, password, domain string
		wantOK                       bool
	}{
		{"user and domain given separately", testUser, testPassword, testDomain, true},
		{"user with no domain", testUser, testPassword, "", true},
		{`DOMAIN\user`, testDomain + `\` + testUser, testPassword, "", true},
		{"user principal name", testUser + "@corp.example", testPassword, "", true},
		{"lower-case domain", testUser, testPassword, strings.ToLower(testDomain), true},
		{"wrong password", testUser, "not-the-password", testDomain, false},
		{"unknown user", "mallory", testPassword, testDomain, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dial := NewNTLMProxyDialContext(nil, *proxy, c.user, c.password, c.domain, nil)
			body, err := get(t, dial, target)
			switch {
			case c.wantOK && err != nil:
				t.Fatalf("request failed: %v", err)
			case c.wantOK && body != "hello through the tunnel":
				t.Fatalf("body = %q", body)
			case !c.wantOK && err == nil:
				t.Fatal("request succeeded, want the proxy to reject the credentials")
			}
		})
	}
}
