package tls

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func TestDANECertificateRequestRoundTrip(t *testing.T) {
	m := &certificateRequestMsgTLS13{daneClientID: true}
	data := mustMarshal(t, m)
	if !bytes.Contains(data, []byte{0x00, 0x3f, 0x00, 0x01, 0x00}) {
		t.Fatalf("missing dane_clientid bytes in %x", data)
	}
	var got certificateRequestMsgTLS13
	if !got.unmarshal(data) || !got.daneClientID {
		t.Fatalf("unmarshal failed or flag not set: %+v", got)
	}
}

func TestDANECertificateRequestNonEmptyRejected(t *testing.T) {
	// type, len24, ctx len 0, extensions len 8, ext 63, len 4, data 03 'abc'
	data := []byte{typeCertificateRequest, 0, 0, 11, 0, 0, 8, 0x00, 0x3f, 0x00, 0x04, 3, 'a', 'b', 'c'}
	var got certificateRequestMsgTLS13
	if got.unmarshal(data) {
		t.Fatal("non-empty ClientName in CertificateRequest accepted")
	}
}

func TestDANECertificateRoundTrip(t *testing.T) {
	const name = "_smtp._client.mta1.example.com"
	m := &certificateMsgTLS13{daneClientID: true, daneClientName: name}
	m.certificate.Certificate = [][]byte{{1, 2, 3}, {4, 5, 6}}
	data := mustMarshal(t, m)
	ext := append([]byte{0x00, 0x3f, 0x00, byte(len(name) + 1), byte(len(name))}, name...)
	if n := bytes.Count(data, ext); n != 1 {
		t.Fatalf("ext appears %d times, want 1", n)
	}
	// Entry 0: cert(3+3) then extensions length 2 bytes; ext must follow it.
	// Offsets: 4 hdr + 1 ctx + 3 list len + 3 cert len + 3 cert = 14.
	if !bytes.HasPrefix(data[14:], append([]byte{0, byte(len(ext))}, ext...)) {
		t.Fatalf("ext not in entry 0: %x", data)
	}
	var got certificateMsgTLS13
	if !got.unmarshal(data) {
		t.Fatal("unmarshal failed")
	}
	if !got.daneClientID || got.daneClientName != name || len(got.certificate.Certificate) != 2 {
		t.Fatalf("bad round trip: %+v", got)
	}
}

func daneCertBytes(extData []byte) []byte {
	ext := append([]byte{0x00, 0x3f, 0x00, byte(len(extData))}, extData...)
	// one entry: cert (len24=1, 0x09), extensions (len16, ext)
	entry := append([]byte{0, 0, 1, 9, 0, byte(len(ext))}, ext...)
	// ctx(1) + cert list (len24, entry)
	msg := append([]byte{0, 0, byte(len(entry))}, entry...)
	msg = append([]byte{0}, msg...)
	return append([]byte{typeCertificate, 0, 0, byte(len(msg))}, msg...)
}

func TestDANECertificateZeroLength(t *testing.T) {
	var got certificateMsgTLS13
	if !got.unmarshal(daneCertBytes([]byte{0})) {
		t.Fatal("unmarshal failed")
	}
	if !got.daneClientID || got.daneClientName != "" {
		t.Fatalf("got %+v", got)
	}
}

func TestDANECertificateMalformed(t *testing.T) {
	for _, d := range [][]byte{{5, 'a'}, {1, 'a', 'b'}, {}} {
		var got certificateMsgTLS13
		if got.unmarshal(daneCertBytes(d)) {
			t.Errorf("accepted malformed %x", d)
		}
	}
}

func TestDANEClientNameTooLong(t *testing.T) {
	m := &certificateMsgTLS13{daneClientID: true, daneClientName: strings.Repeat("a", 256)}
	m.certificate.Certificate = [][]byte{{1}}
	if _, err := m.marshal(); err == nil {
		t.Fatal("expected error")
	}
}

func TestDANEClientHelloFlag(t *testing.T) {
	m := &clientHelloMsg{
		vers: VersionTLS12, random: make([]byte, 32),
		cipherSuites: []uint16{TLS_AES_128_GCM_SHA256}, compressionMethods: []uint8{0},
		serverName: "example.com",
	}
	base := mustMarshal(t, m)
	// Walk to the extensions length: 4 hdr, 2 vers, 32 random, sid, suites, comp.
	off := 4 + 2 + 32
	off += 1 + int(base[off])
	off += 2 + (int(base[off])<<8 | int(base[off+1]))
	off += 1 + int(base[off])
	out := append(append([]byte{}, base...), 0x00, 0x3f, 0x00, 0x01, 0x00)
	el := len(out) - off - 2
	out[off], out[off+1] = byte(el>>8), byte(el)
	n := len(out) - 4
	out[1], out[2], out[3] = byte(n>>16), byte(n>>8), byte(n)
	var got clientHelloMsg
	if !got.unmarshal(out) {
		t.Fatal("unmarshal failed")
	}
	if !got.daneClientIDInCH {
		t.Fatal("flag not set")
	}
	if !got.unmarshal(base) || got.daneClientIDInCH {
		t.Fatal("flag set without extension")
	}
}

func TestValidClientName(t *testing.T) {
	label := func(n int) string { return strings.Repeat("a", n) }
	// 253 octets: 3 labels of 63 + 1 of 61 with dots = 63*3+61+3 = 253
	long253 := label(63) + "." + label(63) + "." + label(63) + "." + label(61)
	long254 := label(63) + "." + label(63) + "." + label(63) + "." + label(62)
	valid := []string{"a.example.com", "_smtp._client.mta1.example.com", "sensor7._device.example.com", long253, "xn--bcher-kva.example"}
	invalid := []string{"", "a.example.com.", "a..b", label(64) + ".com", long254, "a b.com", "a\\.b.com", "bücher.example"}
	if len(long253) != 253 || len(long254) != 254 {
		t.Fatal("bad test data")
	}
	for _, n := range valid {
		if !validClientName(n) {
			t.Errorf("%q should be valid", n)
		}
	}
	for _, n := range invalid {
		if validClientName(n) {
			t.Errorf("%q should be invalid", n)
		}
	}
}

func TestDANECertificateDuplicateRejected(t *testing.T) {
	one := []byte{0x00, 0x3f, 0x00, 0x02, 0x01, 'a'}
	ext := append(append([]byte{}, one...), one...)
	entry := append([]byte{0, 0, 1, 9, 0, byte(len(ext))}, ext...)
	msg := append([]byte{0, 0, byte(len(entry))}, entry...)
	msg = append([]byte{0}, msg...)
	data := append([]byte{typeCertificate, 0, 0, byte(len(msg))}, msg...)
	var got certificateMsgTLS13
	if got.unmarshal(data) {
		t.Fatal("duplicate dane_clientid in leaf entry accepted")
	}
}

// --- handshake behaviour ---

func daneTestCert(t *testing.T) Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "dane test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

type daneResult struct {
	serverState, clientState ConnectionState
	serverErr, clientErr     error
	serverReadErr            error // with serverReads: the error from the server's first Read
	clientSent               alert // the fatal alert the client sent, if any
}

// runDANE does a handshake over a local TCP pipe. clientErr includes any
// alert the client received after its handshake finished.
func runDANE(t *testing.T, cli, srv *Config) daneResult {
	t.Helper()
	return runDANEOpts(t, cli, srv, false)
}

// runDANEOpts is runDANE; if serverReads is set, the server does a Read after
// its handshake (to observe an alert the client sends late) instead of
// closing straight away.
func runDANEOpts(t *testing.T, cli, srv *Config, serverReads bool) daneResult {
	t.Helper()
	var r daneResult
	c, s := localPipe(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		cc := Client(c, cli)
		defer func() {
			cc.out.Lock()
			if oe, ok := errors.AsType[*net.OpError](cc.out.err); ok {
				r.clientSent, _ = oe.Err.(alert)
			}
			cc.out.Unlock()
		}()
		if err := cc.Handshake(); err != nil {
			r.clientErr = err
			c.Close()
			return
		}
		r.clientState = cc.ConnectionState()
		_, err := io.ReadAll(cc)
		r.clientErr = err
		c.Close()
	}()
	sc := Server(s, srv)
	r.serverErr = sc.Handshake()
	if r.serverErr == nil {
		r.serverState = sc.ConnectionState()
		if serverReads {
			s.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, r.serverReadErr = sc.Read(make([]byte, 1))
		}
		sc.Close()
	}
	s.Close()
	<-done
	return r
}

func daneConfigs(t *testing.T) (cli, srv *Config) {
	cert := daneTestCert(t)
	cli = &Config{InsecureSkipVerify: true, MinVersion: VersionTLS13, Certificates: []Certificate{cert}}
	srv = &Config{Certificates: []Certificate{daneTestCert(t)}, MinVersion: VersionTLS13, ClientAuth: RequireAnyClientCert}
	return
}

func wantAlert(t *testing.T, err error, want alert) {
	t.Helper()
	a, ok := RemoteAlert(err)
	if !ok || alert(a) != want {
		t.Fatalf("got error %v, want alert %d", err, want)
	}
}

func TestDANEHappyPath(t *testing.T) {
	const name = "dev1._device.example.com"
	cli, srv := daneConfigs(t)
	srv.DANEClientAuth = true
	cli.DANEClientName = name
	var seen string
	srv.VerifyConnection = func(cs ConnectionState) error { seen = cs.DANEClientName; return nil }
	r := runDANE(t, cli, srv)
	if r.serverErr != nil || r.clientErr != nil {
		t.Fatalf("server %v, client %v", r.serverErr, r.clientErr)
	}
	if seen != name || r.serverState.DANEClientName != name {
		t.Fatalf("VerifyConnection saw %q, final state %q", seen, r.serverState.DANEClientName)
	}
	if !r.clientState.DANEClientIDRequested {
		t.Fatal("client DANEClientIDRequested false")
	}
}

func TestDANEClientNameLowercased(t *testing.T) {
	cli, srv := daneConfigs(t)
	srv.DANEClientAuth = true
	cli.DANEClientName = "Dev1._Device.EXAMPLE.com"
	var seen string
	srv.VerifyConnection = func(cs ConnectionState) error { seen = cs.DANEClientName; return nil }
	r := runDANE(t, cli, srv)
	if r.serverErr != nil || r.clientErr != nil {
		t.Fatalf("server %v, client %v", r.serverErr, r.clientErr)
	}
	const want = "dev1._device.example.com"
	if seen != want || r.serverState.DANEClientName != want {
		t.Fatalf("VerifyConnection saw %q, final state %q, want %q", seen, r.serverState.DANEClientName, want)
	}
}

func TestDANEServerNotAdvertising(t *testing.T) {
	cli, srv := daneConfigs(t)
	cli.DANEClientName = "dev1._device.example.com"
	r := runDANE(t, cli, srv)
	if r.serverErr != nil || r.clientErr != nil {
		t.Fatalf("server %v, client %v", r.serverErr, r.clientErr)
	}
	if r.serverState.DANEClientName != "" || r.clientState.DANEClientIDRequested {
		t.Fatalf("name %q requested %v", r.serverState.DANEClientName, r.clientState.DANEClientIDRequested)
	}
}

func TestDANEUnsolicited(t *testing.T) {
	cli, srv := daneConfigs(t)
	cli.DANEClientName = "dev1._device.example.com"
	cli.testingForceDANEExt = true
	r := runDANE(t, cli, srv)
	if r.serverErr == nil || !strings.Contains(r.serverErr.Error(), "unsupported extension") {
		t.Fatalf("server error %v", r.serverErr)
	}
	wantAlert(t, r.clientErr, alertUnsupportedExtension)
}

func TestDANEZeroLengthName(t *testing.T) {
	cli, srv := daneConfigs(t)
	srv.DANEClientAuth = true
	cli.testingForceDANEExt = true // name ""
	r := runDANE(t, cli, srv)
	if r.serverErr == nil {
		t.Fatal("server accepted zero-length name")
	}
	wantAlert(t, r.clientErr, alertHandshakeFailure)
}

func TestDANEInvalidName(t *testing.T) {
	cli, srv := daneConfigs(t)
	srv.DANEClientAuth = true
	cli.DANEClientName = "a..example.com"
	calls := 0
	srv.VerifyConnection = func(ConnectionState) error { calls++; return nil }
	r := runDANE(t, cli, srv)
	if r.serverErr == nil {
		t.Fatal("server accepted invalid name")
	}
	wantAlert(t, r.clientErr, alertHandshakeFailure)
	if calls != 0 {
		t.Fatalf("VerifyConnection called %d times", calls)
	}
}

func TestDANEInClientHello(t *testing.T) {
	cli, srv := daneConfigs(t)
	cli.testingDANEInCH = true
	r := runDANE(t, cli, srv)
	if r.serverErr == nil {
		t.Fatal("server accepted dane_clientid in ClientHello")
	}
	wantAlert(t, r.clientErr, alertIllegalParameter)
}

func TestDANEClientNoCert(t *testing.T) {
	cli, srv := daneConfigs(t)
	cli.Certificates = nil
	cli.DANEClientName = "dev1._device.example.com"
	srv.ClientAuth = RequestClientCert
	srv.DANEClientAuth = true
	r := runDANE(t, cli, srv)
	if r.serverErr != nil || r.clientErr != nil {
		t.Fatalf("server %v, client %v", r.serverErr, r.clientErr)
	}
	if r.serverState.DANEClientName != "" {
		t.Fatalf("server saw %q", r.serverState.DANEClientName)
	}
}

func TestDANENoCertRequest(t *testing.T) {
	cli, srv := daneConfigs(t)
	cli.DANEClientName = "dev1._device.example.com"
	srv.ClientAuth = NoClientCert
	srv.DANEClientAuth = true
	r := runDANE(t, cli, srv)
	if r.serverErr != nil || r.clientErr != nil {
		t.Fatalf("server %v, client %v", r.serverErr, r.clientErr)
	}
	if r.clientState.DANEClientIDRequested || r.serverState.DANEClientName != "" {
		t.Fatal("unexpected DANE state")
	}
}

func TestDANETLS12Ignored(t *testing.T) {
	cli, srv := daneConfigs(t)
	cli.MinVersion, cli.MaxVersion = VersionTLS12, VersionTLS12
	srv.MinVersion, srv.MaxVersion = VersionTLS12, VersionTLS12
	srv.DANEClientAuth = true
	cli.DANEClientName = "dev1._device.example.com"
	r := runDANE(t, cli, srv)
	if r.serverErr != nil || r.clientErr != nil {
		t.Fatalf("server %v, client %v", r.serverErr, r.clientErr)
	}
	if r.serverState.DANEClientName != "" || r.clientState.DANEClientIDRequested {
		t.Fatal("DANE state set on TLS 1.2")
	}
}

func TestDANEServerCertCarries63(t *testing.T) {
	// A server that sends dane_clientid in its Certificate (hook) must be
	// rejected by the client with unsupported_extension.
	cli, srv := daneConfigs(t)
	srv.testingDANEServerExt = daneHookCertificate
	r := runDANE(t, cli, srv)
	if r.clientErr == nil {
		t.Fatal("client accepted dane_clientid in server Certificate")
	}
	if r.serverErr == nil {
		t.Fatal("server handshake did not see the alert")
	}
	wantAlert(t, r.serverErr, alertUnsupportedExtension)
}

// In these tests the server misplaces dane_clientid; the client must send
// illegal_parameter, which the server sees.
func testDANEMisplaced(t *testing.T, hook uint8, tune func(cli, srv *Config)) {
	cli, srv := daneConfigs(t)
	srv.testingDANEServerExt = hook
	if tune != nil {
		tune(cli, srv)
	}
	r := runDANEOpts(t, cli, srv, true)
	if r.clientErr == nil {
		t.Fatal("client accepted misplaced dane_clientid")
	}
	if r.clientSent != alertIllegalParameter {
		t.Fatalf("client sent alert %d, want %d (client err %v)", r.clientSent, alertIllegalParameter, r.clientErr)
	}
}

func TestDANEInServerHello(t *testing.T) { testDANEMisplaced(t, daneHookServerHello, nil) }
func TestDANEInHRR(t *testing.T) {
	testDANEMisplaced(t, daneHookHRR, func(cli, srv *Config) {
		cli.CurvePreferences = []CurveID{CurveP256, CurveP384}
		srv.CurvePreferences = []CurveID{CurveP384}
	})
}
func TestDANEInEncryptedExtensions(t *testing.T) {
	testDANEMisplaced(t, daneHookEncryptedExtensions, nil)
}
func TestDANEInNewSessionTicket(t *testing.T) {
	// The client only advertises PSK modes (so receives tickets) with a cache.
	testDANEMisplaced(t, daneHookNewSessionTicket, func(cli, srv *Config) {
		cli.ClientSessionCache = NewLRUClientSessionCache(2)
	})
}

func TestDANENonLeafIgnored(t *testing.T) {
	ext := []byte{0x00, 0x3f, 0x00, 0x02, 0x01, 'a'}
	entry0 := []byte{0, 0, 1, 9, 0, 0}
	entry1 := append([]byte{0, 0, 1, 8, 0, byte(len(ext))}, ext...)
	list := append(entry0, entry1...)
	msg := append([]byte{0, 0, 0, byte(len(list))}, list...)
	msg = append([]byte{typeCertificate, 0, 0, byte(len(msg))}, msg...)
	var got certificateMsgTLS13
	if !got.unmarshal(msg) {
		t.Fatal("unmarshal failed")
	}
	if got.daneClientID || got.daneClientName != "" || len(got.certificate.Certificate) != 2 {
		t.Fatalf("non-leaf extension not ignored: %+v", got)
	}
}

// daneResumeConfigs returns configs for resumption tests: DANE on, a client
// session cache keyed by ServerName, and both clocks reading *now, which
// starts at a whole second inside daneTestCert's validity.
func daneResumeConfigs(t *testing.T) (cli, srv *Config, now *time.Time) {
	t.Helper()
	cli, srv = daneConfigs(t)
	srv.DANEClientAuth = true
	cli.DANEClientName = "dev1._device.example.com"
	cli.ServerName = "server.example.com"
	cli.ClientSessionCache = NewLRUClientSessionCache(4)
	clock := time.Unix(time.Now().Unix(), 0)
	now = &clock
	cli.Time = func() time.Time { return *now }
	srv.Time = cli.Time
	return cli, srv, now
}

// daneCachedTicket returns the client's cached session, or nil.
func daneCachedTicket(cli *Config) *SessionState {
	cs, ok := cli.ClientSessionCache.Get(cli.ServerName)
	if !ok || cs == nil {
		return nil
	}
	return cs.session
}

// daneTicketLifetime returns the lifetime of the client's cached ticket,
// measured from now.
func daneTicketLifetime(t *testing.T, cli *Config, now time.Time) time.Duration {
	t.Helper()
	s := daneCachedTicket(cli)
	if s == nil {
		t.Fatal("no ticket cached")
	}
	return time.Unix(int64(s.useBy), 0).Sub(now)
}

func daneRunOK(t *testing.T, cli, srv *Config, what string) daneResult {
	t.Helper()
	r := runDANE(t, cli, srv)
	if r.serverErr != nil || r.clientErr != nil {
		t.Fatalf("%s: server %v client %v", what, r.serverErr, r.clientErr)
	}
	return r
}

func TestDANEResumption(t *testing.T) {
	cli, srv, now := daneResumeConfigs(t)
	cli.DANEClientName = "Dev1._Device.Example.COM"
	const name = "dev1._device.example.com"
	var hookName string
	srv.DANESessionDeadline = func(cs ConnectionState) time.Time {
		hookName = cs.DANEClientName
		return now.Add(90700 * time.Millisecond)
	}
	var seen []string
	srv.VerifyConnection = func(cs ConnectionState) error { seen = append(seen, cs.DANEClientName); return nil }
	want := time.Unix(now.Unix()+90, 0)

	r1 := daneRunOK(t, cli, srv, "first")
	if r1.serverState.DidResume || r1.serverState.DANEClientName != name || hookName != name {
		t.Fatalf("first: resumed %v, name %q, hook saw %q", r1.serverState.DidResume, r1.serverState.DANEClientName, hookName)
	}
	if !r1.serverState.DANESessionDeadline.Equal(want) {
		t.Fatalf("first: deadline %v, want %v", r1.serverState.DANESessionDeadline, want)
	}

	r2 := daneRunOK(t, cli, srv, "second")
	if !r2.serverState.DidResume {
		t.Fatal("second connection did not resume")
	}
	if r2.serverState.DANEClientName != name || len(seen) != 2 || seen[1] != name {
		t.Fatalf("resumed: name %q, VerifyConnection saw %q", r2.serverState.DANEClientName, seen)
	}
	if !r2.serverState.DANESessionDeadline.Equal(want) {
		t.Fatalf("resumed: deadline %v, want %v", r2.serverState.DANESessionDeadline, want)
	}
	if !r2.clientState.DidResume || r2.clientState.DANEClientIDRequested {
		t.Fatalf("client: resumed %v, DANEClientIDRequested %v", r2.clientState.DidResume, r2.clientState.DANEClientIDRequested)
	}
}

func TestDANETicketLifetime(t *testing.T) {
	for _, tc := range []struct {
		name  string
		after time.Duration
		want  time.Duration
	}{
		{"90s", 90 * time.Second, 90 * time.Second},
		{"30 days", 30 * 24 * time.Hour, maxSessionTicketLifetime},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cli, srv, now := daneResumeConfigs(t)
			srv.DANESessionDeadline = func(ConnectionState) time.Time { return now.Add(tc.after) }
			daneRunOK(t, cli, srv, "handshake")
			if got := daneTicketLifetime(t, cli, *now); got != tc.want {
				t.Fatalf("ticket lifetime %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDANEResumeAfterDeadline(t *testing.T) {
	cli, srv, now := daneResumeConfigs(t)
	start := *now
	srv.DANESessionDeadline = func(ConnectionState) time.Time { return now.Add(60 * time.Second) }
	var seen []string
	srv.VerifyConnection = func(cs ConnectionState) error { seen = append(seen, cs.DANEClientName); return nil }

	daneRunOK(t, cli, srv, "first")
	*now = start.Add(59 * time.Second)
	r2 := daneRunOK(t, cli, srv, "second")
	if !r2.serverState.DidResume {
		t.Fatal("second connection, before the deadline, did not resume")
	}

	*now = start.Add(60 * time.Second)
	if daneTicketLifetime(t, cli, *now) < 0 {
		t.Fatal("client would not offer its ticket")
	}
	cli.DANEClientName = "dev2._device.example.com"
	r3 := daneRunOK(t, cli, srv, "third")
	if r3.serverState.DidResume || r3.clientState.DidResume {
		t.Fatal("third connection, at the deadline, resumed")
	}
	if !r3.clientState.DANEClientIDRequested {
		t.Fatal("third connection: CertificateRequest did not carry dane_clientid")
	}
	if r3.serverState.DANEClientName != "dev2._device.example.com" || seen[len(seen)-1] != "dev2._device.example.com" {
		t.Fatalf("third: name %q, VerifyConnection saw %q", r3.serverState.DANEClientName, seen)
	}
}

func TestDANEChainedDeadline(t *testing.T) {
	cli, srv, now := daneResumeConfigs(t)
	start := *now
	calls := 0
	srv.DANESessionDeadline = func(ConnectionState) time.Time { calls++; return now.Add(100 * time.Second) }

	daneRunOK(t, cli, srv, "first")
	*now = start.Add(10 * time.Second)
	r2 := daneRunOK(t, cli, srv, "second")
	if !r2.serverState.DidResume {
		t.Fatal("second connection did not resume")
	}
	if calls != 1 {
		t.Fatalf("hook called %d times after the resumed connection, want 1", calls)
	}
	if got := daneTicketLifetime(t, cli, *now); got != 90*time.Second {
		t.Fatalf("chained ticket lifetime %v, want 90s", got)
	}
	if want := start.Add(100 * time.Second); !r2.serverState.DANESessionDeadline.Equal(want) {
		t.Fatalf("resumed deadline %v, want %v", r2.serverState.DANESessionDeadline, want)
	}

	*now = start.Add(100 * time.Second)
	r3 := daneRunOK(t, cli, srv, "third")
	if r3.serverState.DidResume {
		t.Fatal("third connection, at the original deadline, resumed")
	}
}

func TestDANENoTicketWithoutDeadline(t *testing.T) {
	for _, tc := range []struct {
		name string
		hook func(now time.Time) func(ConnectionState) time.Time
	}{
		{"nil hook", func(time.Time) func(ConnectionState) time.Time { return nil }},
		{"zero time", func(time.Time) func(ConnectionState) time.Time {
			return func(ConnectionState) time.Time { return time.Time{} }
		}},
		{"past", func(now time.Time) func(ConnectionState) time.Time {
			return func(ConnectionState) time.Time { return now.Add(-time.Second) }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cli, srv, now := daneResumeConfigs(t)
			srv.DANESessionDeadline = tc.hook(*now)
			r := daneRunOK(t, cli, srv, "handshake")
			if r.serverState.DANEClientName == "" {
				t.Fatal("no ClientName on the full handshake")
			}
			if !r.serverState.DANESessionDeadline.IsZero() {
				t.Fatalf("deadline %v with no ticket", r.serverState.DANESessionDeadline)
			}
			if daneCachedTicket(cli) != nil {
				t.Fatal("ticket issued without a deadline")
			}
		})
	}

	t.Run("no ClientName", func(t *testing.T) {
		cli, srv, _ := daneResumeConfigs(t)
		cli.DANEClientName = ""
		srv.ClientAuth = RequestClientCert
		daneRunOK(t, cli, srv, "first")
		if daneCachedTicket(cli) == nil {
			t.Fatal("no ordinary ticket without a ClientName")
		}
		r2 := daneRunOK(t, cli, srv, "second")
		if !r2.serverState.DidResume || r2.serverState.DANEClientName != "" || !r2.serverState.DANESessionDeadline.IsZero() {
			t.Fatalf("second: resumed %v, name %q, deadline %v", r2.serverState.DidResume, r2.serverState.DANEClientName, r2.serverState.DANESessionDeadline)
		}
	})
}

func TestDANETicketDeadlineTooClose(t *testing.T) {
	for _, tc := range []struct {
		name  string
		start time.Duration // clock offset from the whole second at the handshake
		after time.Duration // deadline offset from the whole second
	}{
		{"500ms", 0, 500 * time.Millisecond},
		{"whole second, 800ms away", 200 * time.Millisecond, time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cli, srv, now := daneResumeConfigs(t)
			deadline := now.Add(tc.after)
			*now = now.Add(tc.start)
			srv.DANESessionDeadline = func(ConnectionState) time.Time { return deadline }
			// The client ignores a zero lifetime, so look at the server too.
			wrapped := 0
			srv.WrapSession = func(cs ConnectionState, ss *SessionState) ([]byte, error) {
				wrapped++
				return srv.EncryptTicket(cs, ss)
			}
			daneRunOK(t, cli, srv, "handshake")
			if wrapped != 0 || daneCachedTicket(cli) != nil {
				t.Fatalf("ticket issued with under a second left (wrapped %d)", wrapped)
			}
		})
	}
}

func TestDANEBoundTicketWithoutDANEClientAuth(t *testing.T) {
	cli, srv, now := daneResumeConfigs(t)
	srv.DANESessionDeadline = func(ConnectionState) time.Time { return now.Add(time.Hour) }
	daneRunOK(t, cli, srv, "first")
	if daneCachedTicket(cli) == nil {
		t.Fatal("no bound ticket")
	}
	srv.DANEClientAuth = false
	srv.ClientAuth = RequestClientCert
	r2 := daneRunOK(t, cli, srv, "second")
	if r2.serverState.DidResume {
		t.Fatal("DANE-bound ticket redeemed without DANEClientAuth")
	}
}

// A ticket that WrapSession fails to wrap is never sent, so the connection
// reports no deadline afterwards, though WrapSession itself saw it. Over
// QUIC, SendSessionTicket returns the error and the connection stays up.
func TestDANETicketWrapErrorQUIC(t *testing.T) {
	cli, srv, now := daneResumeConfigs(t)
	want := now.Add(time.Minute)
	srv.DANESessionDeadline = func(ConnectionState) time.Time { return want }
	errWrap := errors.New("wrap failed")
	var wrapSaw time.Time
	srv.WrapSession = func(cs ConnectionState, _ *SessionState) ([]byte, error) {
		wrapSaw = cs.DANESessionDeadline
		return nil, errWrap
	}
	qc := newTestQUICClient(t, &QUICConfig{TLSConfig: cli})
	qc.conn.SetTransportParameters(nil)
	qs := newTestQUICServer(t, &QUICConfig{TLSConfig: srv})
	qs.conn.SetTransportParameters(nil)
	if err := runTestQUICConnection(context.Background(), qc, qs, nil); !errors.Is(err, errWrap) {
		t.Fatalf("got %v, want the WrapSession error", err)
	}
	cs := qs.conn.ConnectionState()
	if cs.DANEClientName != cli.DANEClientName || !wrapSaw.Equal(want) {
		t.Fatalf("name %q, WrapSession saw deadline %v; want %q, %v", cs.DANEClientName, wrapSaw, cli.DANEClientName, want)
	}
	if !cs.DANESessionDeadline.IsZero() {
		t.Fatalf("deadline %v reported with no ticket sent", cs.DANESessionDeadline)
	}
}

func TestRemoteAlert(t *testing.T) {
	cli, srv := daneConfigs(t)
	srv.DANEClientAuth = true
	cli.DANEClientName = "a..example.com"
	r := runDANE(t, cli, srv)
	a, ok := RemoteAlert(r.clientErr)
	if !ok || a != AlertError(alertHandshakeFailure) {
		t.Fatalf("RemoteAlert(%v) = %v, %v", r.clientErr, a, ok)
	}
	if a, ok := RemoteAlert(fmt.Errorf("w: %w", AlertError(alertDecodeError))); !ok || a != AlertError(alertDecodeError) {
		t.Fatalf("wrapped AlertError: %v %v", a, ok)
	}
	if _, ok := RemoteAlert(errors.New("x")); ok {
		t.Fatal("plain error reported as alert")
	}
	if _, ok := RemoteAlert(nil); ok {
		t.Fatal("nil reported as alert")
	}
}

func TestVerifyConnectionAlertError(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		want   alert
		client bool // VerifyConnection on the client; the server sees the alert
		tls12  bool
	}{
		{name: "server alert", err: fmt.Errorf("no: %w", AlertError(alertHandshakeFailure)), want: alertHandshakeFailure},
		{name: "server plain", err: errors.New("no"), want: alertBadCertificate},
		{name: "server close_notify", err: AlertError(alertCloseNotify), want: alertBadCertificate},
		{name: "server user_canceled", err: AlertError(alertUserCanceled), want: alertBadCertificate},
		{name: "server no_renegotiation", err: AlertError(alertNoRenegotiation), want: alertBadCertificate},
		{name: "client alert", err: AlertError(alertHandshakeFailure), want: alertHandshakeFailure, client: true},
		{name: "tls12 server alert", err: AlertError(alertHandshakeFailure), want: alertHandshakeFailure, tls12: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cli, srv := daneConfigs(t)
			if tc.tls12 {
				cli.MinVersion, cli.MaxVersion = VersionTLS12, VersionTLS12
				srv.MinVersion, srv.MaxVersion = VersionTLS12, VersionTLS12
			}
			fail := func(ConnectionState) error { return tc.err }
			if tc.client {
				cli.VerifyConnection = fail
			} else {
				srv.VerifyConnection = fail
			}
			r := runDANE(t, cli, srv)
			if tc.client {
				if r.clientErr == nil {
					t.Fatal("client accepted")
				}
				wantAlert(t, r.serverErr, tc.want)
				return
			}
			if r.serverErr == nil {
				t.Fatal("server accepted")
			}
			wantAlert(t, r.clientErr, tc.want)
		})
	}
}

func TestDANEInSecondClientHello(t *testing.T) {
	cli, srv := daneConfigs(t)
	// Force a HelloRetryRequest: the client's first key share is not
	// acceptable to the server.
	cli.CurvePreferences = []CurveID{CurveP256, CurveP384}
	srv.CurvePreferences = []CurveID{CurveP384}
	r := runDANE(t, cli, srv)
	if r.serverErr != nil || r.clientErr != nil || !r.serverState.HelloRetryRequest {
		t.Fatalf("baseline: HRR %v, server %v, client %v", r.serverState.HelloRetryRequest, r.serverErr, r.clientErr)
	}
	cli.testingDANEInCH2 = true
	r = runDANE(t, cli, srv)
	if r.serverErr == nil {
		t.Fatal("server accepted dane_clientid in second ClientHello")
	}
	wantAlert(t, r.clientErr, alertIllegalParameter)
}

func TestDANESetClientIDEmptyCert(t *testing.T) {
	m := &certificateMsgTLS13{}
	m.setDANEClientID(&Config{DANEClientName: "dev1._device.example.com"}, true)
	if m.daneClientID {
		t.Fatal("extension set on empty Certificate")
	}
	m.certificate.Certificate = [][]byte{{1}}
	m.setDANEClientID(&Config{DANEClientName: "dev1._device.example.com"}, true)
	if !m.daneClientID || m.daneClientName != "dev1._device.example.com" {
		t.Fatalf("extension not set: %+v", m)
	}
}

func TestDANEConfigClone(t *testing.T) {
	c := &Config{DANEClientAuth: true, DANEClientName: "x._y.example.com", testingForceDANEExt: true, testingDANEInCH: true, testingDANEInCH2: true, testingDANEServerExt: 5,
		DANESessionDeadline: func(ConnectionState) time.Time { return time.Time{} }}
	d := c.Clone()
	if !d.DANEClientAuth || d.DANEClientName != c.DANEClientName || !d.testingForceDANEExt || !d.testingDANEInCH || !d.testingDANEInCH2 || d.testingDANEServerExt != 5 || d.DANESessionDeadline == nil {
		t.Fatalf("clone lost fields: %+v", d)
	}
}

func daneTestSessionState(name string, deadline uint64) *SessionState {
	return &SessionState{
		version:        VersionTLS13,
		cipherSuite:    TLS_AES_128_GCM_SHA256,
		createdAt:      1767225000,
		secret:         []byte{1, 2, 3, 4},
		daneClientName: name,
		daneDeadline:   deadline,
	}
}

func TestDANESessionStateRoundTrip(t *testing.T) {
	const name = "dev1._device.example.com"
	bound, err := daneTestSessionState(name, 1767225600).Bytes()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseSessionState(bound)
	if err != nil {
		t.Fatal(err)
	}
	if got.daneClientName != name || got.daneDeadline != 1767225600 {
		t.Errorf("bound: got (%q, %d)", got.daneClientName, got.daneDeadline)
	}
	unbound, err := daneTestSessionState("", 0).Bytes()
	if err != nil {
		t.Fatal(err)
	}
	got, err = ParseSessionState(unbound)
	if err != nil {
		t.Fatal(err)
	}
	if got.daneClientName != "" || got.daneDeadline != 0 {
		t.Errorf("unbound: got (%q, %d)", got.daneClientName, got.daneDeadline)
	}
	if !bytes.Equal(bound[:len(bound)-(1+len(name)+8)], unbound) {
		t.Error("unbound encoding is not the bound encoding minus the trailer")
	}
}

func TestDANESessionStateMalformed(t *testing.T) {
	unbound, err := daneTestSessionState("", 0).Bytes()
	if err != nil {
		t.Fatal(err)
	}
	trailer := func(name string, deadline uint64) []byte {
		out := append([]byte(nil), unbound...)
		out = append(out, byte(len(name)))
		out = append(out, name...)
		for i := 7; i >= 0; i-- {
			out = append(out, byte(deadline>>(8*uint(i))))
		}
		return out
	}
	bound := trailer("dev1._device.example.com", 1767225600)
	if want, _ := daneTestSessionState("dev1._device.example.com", 1767225600).Bytes(); !bytes.Equal(bound, want) {
		t.Fatal("test trailer disagrees with Bytes")
	}
	if _, err := ParseSessionState(bound); err != nil {
		t.Fatalf("valid bound encoding rejected: %v", err)
	}
	for name, data := range map[string][]byte{
		"empty name":    trailer("", 1),
		"invalid name":  trailer("a..b", 1767225600),
		"zero deadline": trailer("dev1._device.example.com", 0),
		"truncated":     bound[:len(bound)-1],
		"trailing byte": append(append([]byte(nil), bound...), 0),
	} {
		if _, err := ParseSessionState(data); err == nil {
			t.Errorf("%s: ParseSessionState succeeded", name)
		}
	}
}
