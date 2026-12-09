package ntlm

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"unicode/utf16"
)

// fakeProxy is an HTTP proxy that requires NTLM authentication on CONNECT and
// verifies the client's NTLMv2 response the way a server does (MS-NLMP 3.3.2):
// it recomputes NTProofStr from the stored NT hash, using the user and domain
// names the client put in its AUTHENTICATE message. On success it tunnels the
// connection to the requested target.
type fakeProxy struct {
	t        *testing.T
	listener net.Listener

	// domain is the proxy's own NetBIOS domain. It is sent as the CHALLENGE
	// TargetName and used to look up accounts whose AUTHENTICATE message names
	// no domain, as a domain member server would.
	domain string
	// accounts maps "DOMAIN\USER" (upper case) to the account's NT hash.
	accounts map[string][]byte
	// challengeFlags are the NegotiateFlags sent in the CHALLENGE message.
	challengeFlags uint32
	// challenge, if set, replaces the CHALLENGE message the proxy would build.
	challenge []byte

	mu       sync.Mutex
	connects []connectRecord
}

type connectRecord struct {
	target      string
	messageType uint32 // NTLM message type in Proxy-Authorization; 0 if none
	user        string // from an AUTHENTICATE message
	domain      string // from an AUTHENTICATE message
	authorized  bool
}

const (
	testDomain   = "CORP"
	testUser     = "alice"
	testPassword = "Pa55w0rd!"
	// NT hash (MD4 of the UTF-16LE password) of testPassword.
	testNTHash = "dae57d78fec919471799ce0fae8236b9"
)

const (
	flagUnicode                 = 0x00000001
	flagRequestTarget           = 0x00000004
	flagNTLM                    = 0x00000200
	flagAlwaysSign              = 0x00008000
	flagTargetTypeDomain        = 0x00010000
	flagExtendedSessionSecurity = 0x00080000
	flagTargetInfo              = 0x00800000
	flagVersion                 = 0x02000000
	flag128                     = 0x20000000
	flagKeyExch                 = 0x40000000
	flag56                      = 0x80000000

	defaultChallengeFlags = flagUnicode | flagRequestTarget | flagNTLM | flagAlwaysSign |
		flagTargetTypeDomain | flagExtendedSessionSecurity | flagTargetInfo | flagVersion |
		flag128 | flag56
)

func newFakeProxy(t *testing.T) *fakeProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hash, _ := hex.DecodeString(testNTHash)
	p := &fakeProxy{
		t:              t,
		listener:       ln,
		domain:         testDomain,
		accounts:       map[string][]byte{testDomain + `\` + strings.ToUpper(testUser): hash},
		challengeFlags: defaultChallengeFlags,
	}
	t.Cleanup(func() { _ = ln.Close() })
	return p
}

// useTLS makes the proxy speak HTTPS with the given certificate.
func (p *fakeProxy) useTLS(cert tls.Certificate) {
	p.listener = tls.NewListener(p.listener, &tls.Config{Certificates: []tls.Certificate{cert}})
}

func (p *fakeProxy) start() { go p.serve() }

func (p *fakeProxy) addr() string { return p.listener.Addr().String() }

func (p *fakeProxy) records() []connectRecord {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]connectRecord(nil), p.connects...)
}

func (p *fakeProxy) record(r connectRecord) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.connects = append(p.connects, r)
}

func (p *fakeProxy) serve() {
	for {
		conn, err := p.listener.Accept()
		if err != nil {
			return
		}
		go p.handle(conn)
	}
}

func (p *fakeProxy) handle(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	br := bufio.NewReader(conn)
	var serverChallenge []byte
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, req.Body)
		if req.Method != http.MethodConnect {
			writeStatus(conn, http.StatusMethodNotAllowed, nil)
			return
		}
		rec := connectRecord{target: req.Host}
		msg, ok := ntlmToken(req.Header.Get("Proxy-Authorization"))
		if !ok {
			p.record(rec)
			writeStatus(conn, http.StatusProxyAuthRequired, http.Header{"Proxy-Authenticate": {"NTLM"}})
			return
		}
		rec.messageType = messageType(msg)
		switch rec.messageType {
		case 1:
			p.record(rec)
			var challenge []byte
			challenge, serverChallenge = p.buildChallenge()
			writeStatus(conn, http.StatusProxyAuthRequired, http.Header{
				"Proxy-Authenticate": {"NTLM " + base64.StdEncoding.EncodeToString(challenge)},
			})
		case 3:
			if serverChallenge == nil {
				p.record(rec)
				writeStatus(conn, http.StatusBadRequest, nil)
				return
			}
			rec.user, rec.domain, rec.authorized = p.verify(msg, serverChallenge)
			p.record(rec)
			if !rec.authorized {
				writeStatus(conn, http.StatusProxyAuthRequired, http.Header{"Proxy-Authenticate": {"NTLM"}})
				return
			}
			p.tunnel(conn, br, req.Host)
			return
		default:
			p.record(rec)
			writeStatus(conn, http.StatusBadRequest, nil)
			return
		}
	}
}

func (p *fakeProxy) tunnel(conn net.Conn, br *bufio.Reader, target string) {
	upstream, err := net.Dial("tcp", target)
	if err != nil {
		writeStatus(conn, http.StatusBadGateway, nil)
		return
	}
	defer func() { _ = upstream.Close() }()
	_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(upstream, br); done <- struct{}{} }()
	go func() { _, _ = io.Copy(conn, upstream); done <- struct{}{} }()
	<-done
}

func writeStatus(w io.Writer, code int, h http.Header) {
	_, _ = fmt.Fprintf(w, "HTTP/1.1 %d %s\r\n", code, http.StatusText(code))
	if h == nil {
		h = http.Header{}
	}
	h.Set("Content-Length", "0")
	_ = h.Write(w)
	_, _ = io.WriteString(w, "\r\n")
}

func ntlmToken(header string) ([]byte, bool) {
	token, ok := strings.CutPrefix(header, "NTLM ")
	if !ok {
		return nil, false
	}
	msg, err := base64.StdEncoding.DecodeString(token)
	if err != nil || len(msg) < 12 || !bytes.Equal(msg[:8], []byte("NTLMSSP\x00")) {
		return nil, false
	}
	return msg, true
}

func messageType(msg []byte) uint32 { return binary.LittleEndian.Uint32(msg[8:12]) }

// buildChallenge returns a CHALLENGE message (MS-NLMP 2.2.1.2) and the server
// challenge in it.
func (p *fakeProxy) buildChallenge() ([]byte, []byte) {
	serverChallenge := make([]byte, 8)
	_, _ = rand.Read(serverChallenge)
	if p.challenge != nil {
		return p.challenge, serverChallenge
	}

	targetName := utf16le(p.domain)
	var info bytes.Buffer
	avPair(&info, 2, utf16le(p.domain))             // MsvAvNbDomainName
	avPair(&info, 1, utf16le("PROXY"))              // MsvAvNbComputerName
	avPair(&info, 4, utf16le("corp.example"))       // MsvAvDnsDomainName
	avPair(&info, 3, utf16le("proxy.corp.example")) // MsvAvDnsComputerName
	ts := make([]byte, 8)
	binary.LittleEndian.PutUint64(ts, 133000000000000000)
	avPair(&info, 7, ts)  // MsvAvTimestamp
	avPair(&info, 0, nil) // MsvAvEOL

	const headerLen = 56
	var b bytes.Buffer
	b.WriteString("NTLMSSP\x00")
	le32(&b, 2)
	varField(&b, len(targetName), headerLen)
	le32(&b, p.challengeFlags)
	b.Write(serverChallenge)
	b.Write(make([]byte, 8)) // Reserved
	varField(&b, info.Len(), headerLen+len(targetName))
	b.Write([]byte{10, 0, 0x61, 0x4a, 0, 0, 0, 15}) // Version: 10.0.19041, NTLMSSP revision 15
	b.Write(targetName)
	b.Write(info.Bytes())
	return b.Bytes(), serverChallenge
}

// verify checks an AUTHENTICATE message (MS-NLMP 2.2.1.3) against the account
// database and returns the user and domain it named.
func (p *fakeProxy) verify(msg, serverChallenge []byte) (user, domain string, ok bool) {
	field := func(offset int) []byte {
		if len(msg) < offset+8 {
			return nil
		}
		n := int(binary.LittleEndian.Uint16(msg[offset:]))
		start := int(binary.LittleEndian.Uint32(msg[offset+4:]))
		if start+n > len(msg) {
			return nil
		}
		return msg[start : start+n]
	}
	nt := field(20)
	domain = fromUTF16LE(field(28))
	user = fromUTF16LE(field(36))
	if len(nt) < 16+28 { // NTProofStr plus the fixed part of the NTLMv2 client challenge
		return user, domain, false
	}

	lookup := domain
	if lookup == "" {
		lookup = p.domain
	}
	ntHash, found := p.accounts[strings.ToUpper(lookup)+`\`+strings.ToUpper(user)]
	if !found {
		return user, domain, false
	}
	// NTOWFv2 uses the names as the client sent them, so a client that names
	// no domain is verified with an empty one.
	responseKey := hmacMD5(ntHash, utf16le(strings.ToUpper(user)+domain))
	want := hmacMD5(responseKey, serverChallenge, nt[16:])
	return user, domain, hmac.Equal(want, nt[:16])
}

func hmacMD5(key []byte, data ...[]byte) []byte {
	m := hmac.New(md5.New, key)
	for _, d := range data {
		m.Write(d)
	}
	return m.Sum(nil)
}

func utf16le(s string) []byte {
	var b bytes.Buffer
	for _, u := range utf16.Encode([]rune(s)) {
		_ = binary.Write(&b, binary.LittleEndian, u)
	}
	return b.Bytes()
}

func fromUTF16LE(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

func avPair(b *bytes.Buffer, id uint16, value []byte) {
	_ = binary.Write(b, binary.LittleEndian, id)
	_ = binary.Write(b, binary.LittleEndian, uint16(len(value)))
	b.Write(value)
}

func le32(b *bytes.Buffer, v uint32) { _ = binary.Write(b, binary.LittleEndian, v) }

func varField(b *bytes.Buffer, length, offset int) {
	_ = binary.Write(b, binary.LittleEndian, uint16(length))
	_ = binary.Write(b, binary.LittleEndian, uint16(length))
	_ = binary.Write(b, binary.LittleEndian, uint32(offset))
}
