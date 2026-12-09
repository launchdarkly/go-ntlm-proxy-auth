package ntlm

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// newTarget starts the HTTP server the client reaches through the proxy.
func newTarget(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "hello through the tunnel")
	}))
	t.Cleanup(srv.Close)
	return srv
}

// get fetches url with a client that dials through dial. Proxy is left nil:
// the NTLM DialContext does the proxying.
func get(t *testing.T, dial DialContext, target string) (string, error) {
	t.Helper()
	client := &http.Client{
		Transport: &http.Transport{Proxy: nil, DialContext: dial, DisableKeepAlives: true},
		Timeout:   5 * time.Second,
	}
	resp, err := client.Get(target)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	return string(body), err
}

func proxyURL(scheme, addr string) url.URL { return url.URL{Scheme: scheme, Host: addr} }

// requireTunnel checks the proxy saw exactly a NEGOTIATE and an AUTHENTICATE,
// both asking to CONNECT to the target, and authorized the second.
func requireTunnel(t *testing.T, p *fakeProxy, target string) {
	t.Helper()
	recs := p.records()
	if len(recs) != 2 {
		t.Fatalf("proxy saw %d CONNECTs, want 2: %+v", len(recs), recs)
	}
	for i, wantType := range []uint32{1, 3} {
		if recs[i].messageType != wantType {
			t.Errorf("CONNECT %d carried NTLM message type %d, want %d", i+1, recs[i].messageType, wantType)
		}
		// Issue #3: the CONNECT must name the destination, not the proxy.
		if recs[i].target != target {
			t.Errorf("CONNECT %d asked for %q, want the destination %q", i+1, recs[i].target, target)
		}
	}
	if !recs[1].authorized {
		t.Errorf("proxy rejected the AUTHENTICATE message (user %q, domain %q)", recs[1].user, recs[1].domain)
	}
}

func TestNewNTLMProxyDialContextTunnelsToTarget(t *testing.T) {
	target := newTarget(t)
	p := newFakeProxy(t)
	p.start()

	dial := NewNTLMProxyDialContext(nil, proxyURL("http", p.addr()), testUser, testPassword, testDomain, nil)
	body, err := get(t, dial, target.URL)
	if err != nil {
		t.Fatal(err)
	}
	if body != "hello through the tunnel" {
		t.Errorf("body = %q", body)
	}
	requireTunnel(t, p, target.Listener.Addr().String())
}

func TestWrapDialContextTunnelsToTarget(t *testing.T) {
	target := newTarget(t)
	p := newFakeProxy(t)
	p.start()

	dial := WrapDialContext((&net.Dialer{}).DialContext, p.addr(), testUser, testPassword, testDomain)
	if _, err := get(t, dial, target.URL); err != nil {
		t.Fatal(err)
	}
	requireTunnel(t, p, target.Listener.Addr().String())
}

func TestNewNTLMProxyDialContextOverHTTPS(t *testing.T) {
	target := newTarget(t)
	tlsSrv := httptest.NewTLSServer(http.NotFoundHandler()) // borrowed for its certificate
	defer tlsSrv.Close()
	clientTLS := tlsSrv.Client().Transport.(*http.Transport).TLSClientConfig

	p := newFakeProxy(t)
	p.useTLS(tlsSrv.TLS.Certificates[0])
	p.start()

	dial := NewNTLMProxyDialContext(nil, proxyURL("https", p.addr()), testUser, testPassword, testDomain, clientTLS)
	if _, err := get(t, dial, target.URL); err != nil {
		t.Fatal(err)
	}
	requireTunnel(t, p, target.Listener.Addr().String())
}

func TestWrongPasswordIsRejected(t *testing.T) {
	target := newTarget(t)
	p := newFakeProxy(t)
	p.start()

	dial := NewNTLMProxyDialContext(nil, proxyURL("http", p.addr()), testUser, "not-the-password", testDomain, nil)
	_, err := get(t, dial, target.URL)
	if err == nil || !strings.Contains(err.Error(), http.StatusText(http.StatusProxyAuthRequired)) {
		t.Fatalf("err = %v, want %q", err, http.StatusText(http.StatusProxyAuthRequired))
	}
}

func TestProxyWithoutNTLMChallengeFails(t *testing.T) {
	target := newTarget(t)

	// A proxy that answers the NEGOTIATE with a bare "NTLM" and no challenge.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = http.ReadRequest(bufio.NewReader(conn))
		writeStatus(conn, http.StatusProxyAuthRequired, http.Header{"Proxy-Authenticate": {"NTLM"}})
	}()

	dial := NewNTLMProxyDialContext(nil, proxyURL("http", ln.Addr().String()), testUser, testPassword, testDomain, nil)
	if _, err := get(t, dial, target.URL); err == nil || !strings.Contains(err.Error(), "no NTLM challenge") {
		t.Fatalf("err = %v, want no NTLM challenge", err)
	}
}

// The account is named the ways a user might configure it.
func TestAccountNames(t *testing.T) {
	cases := []struct {
		name           string
		user, domain   string
		accountDomain  string // domain the account lives in, if not the proxy's
		wantAuthorized bool
	}{
		{name: "user and domain given separately", user: testUser, domain: testDomain, wantAuthorized: true},
		{name: "user with no domain", user: testUser, domain: "", wantAuthorized: true},
		{name: `DOMAIN\user`, user: testDomain + `\` + testUser, domain: "", wantAuthorized: true},
		// The proxy is in CORP, the account in TRUSTED (a trusted domain). The
		// configured domain has to reach the AUTHENTICATE message.
		{name: "account in another domain", user: testUser, domain: "TRUSTED", accountDomain: "TRUSTED", wantAuthorized: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			target := newTarget(t)
			p := newFakeProxy(t)
			if c.accountDomain != "" {
				hash := p.accounts[testDomain+`\`+strings.ToUpper(testUser)]
				p.accounts = map[string][]byte{c.accountDomain + `\` + strings.ToUpper(testUser): hash}
			}
			p.start()

			dial := NewNTLMProxyDialContext(nil, proxyURL("http", p.addr()), c.user, testPassword, c.domain, nil)
			_, err := get(t, dial, target.URL)
			recs := p.records()
			last := connectRecord{}
			if len(recs) > 0 {
				last = recs[len(recs)-1]
			}
			if c.wantAuthorized && err != nil {
				t.Fatalf("err = %v; AUTHENTICATE named user %q, domain %q", err, last.user, last.domain)
			}
			if !c.wantAuthorized && err == nil {
				t.Fatal("authorized, want rejected")
			}
		})
	}
}

// Windows servers set NTLMSSP_NEGOTIATE_KEY_EXCH in the CHALLENGE when the
// client offers it, and some set it regardless.
func TestServerNegotiatesKeyExchange(t *testing.T) {
	t.Skip("go-ntlmssp v0.1.1 rejects NTLMSSP_NEGOTIATE_KEY_EXCH; upstream supports it since #82, which is not yet released")
	target := newTarget(t)
	p := newFakeProxy(t)
	p.challengeFlags |= flagKeyExch
	p.start()

	dial := NewNTLMProxyDialContext(nil, proxyURL("http", p.addr()), testUser, testPassword, testDomain, nil)
	if _, err := get(t, dial, target.URL); err != nil {
		t.Fatal(err)
	}
	requireTunnel(t, p, target.Listener.Addr().String())
}

// GHSA-pjcq-xvwq-hhpj: a CHALLENGE whose TargetName offset plus length
// overflows uint32 must produce an error, not a panic.
func TestMalformedChallengeDoesNotPanic(t *testing.T) {
	target := newTarget(t)
	p := newFakeProxy(t)
	challenge, _ := p.buildChallenge()
	binary.LittleEndian.PutUint16(challenge[12:], 0x20)       // TargetName length
	binary.LittleEndian.PutUint16(challenge[14:], 0x20)       // TargetName max length
	binary.LittleEndian.PutUint32(challenge[16:], 0xfffffff0) // TargetName offset
	p.challenge = challenge
	p.start()

	dial := NewNTLMProxyDialContext(nil, proxyURL("http", p.addr()), testUser, testPassword, testDomain, nil)
	var err error
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("panicked on a malformed challenge: %v", r)
			}
		}()
		var conn net.Conn
		conn, err = dial(context.Background(), "tcp", target.Listener.Addr().String())
		if conn != nil {
			_ = conn.Close()
		}
	}()
	if err == nil {
		t.Fatal("dial succeeded with a malformed challenge")
	}
}
