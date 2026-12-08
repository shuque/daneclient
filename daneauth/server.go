package daneauth

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"time"

	"github.com/shuque/dane/v2"
	"github.com/shuque/daneclient/tls"
)

// Policy says what the server does with a client that is not
// authenticated by DANE.
type Policy int

const (
	// Required aborts the handshake with handshake_failure (the default).
	Required Policy = iota
	// Optional completes the handshake; the client is unauthenticated.
	Optional
)

const (
	defaultLookupTimeout  = 5 * time.Second
	alertHandshakeFailure = tls.AlertError(40)
)

// ServerOptions configures a Server.
type ServerOptions struct {
	Certificates  []tls.Certificate                // server's own certs
	Resolver      *dane.Resolver                   // required
	Allowlist     *Allowlist                       // nil = any name
	Policy        Policy                           // zero value = Required
	LookupTimeout time.Duration                    // 0 = 5s
	AllowedUsages []dane.Usage                     // nil = all
	Roots         *x509.CertPool                   // for PKIX-TA/EE; nil = system
	Logf          func(format string, args ...any) // nil = no logging

	// DisableResumption sends no session tickets. By default the server
	// issues tickets, and a ticket from an authenticated connection is
	// bound to its ClientName until the TLSA answer expires (draft
	// section 8.3).
	DisableResumption bool

	now func() time.Time // test clock for the TLSA cache and TLS stack; nil = time.Now
}

// AuthResult is the outcome of DANE client authentication on one
// connection. ClientName is in lowercase, so applications can compare it
// as an exact string.
type AuthResult struct {
	Authenticated bool
	ClientName    string       // lowercased; "" if none
	Verify        *dane.Result // nil if verification never ran or dane.Verify returned no result (e.g. ErrNoChain)
	RRset         *dane.RRset  // nil if lookup failed or never ran; shared, read-only
	Cached        bool         // TLSA answer came from cache
	Reason        string       // short, stable reason
	Err           error

	// Resumed is set if the connection resumed a session (draft section
	// 8.3). It is then authenticated as the ClientName bound to the
	// ticket, with no TLSA lookup: Verify and RRset are nil.
	Resumed bool
	// SessionDeadline is the deadline a session ticket from this
	// connection gets, if one is issued: until then the ticket may resume
	// it as ClientName. On a full handshake it is the expiry of the TLSA
	// answer, rounded down to the second; on a resumed connection, the
	// deadline inherited from the ticket. It is zero otherwise, including
	// when DisableResumption is set.
	SessionDeadline time.Time
}

// Server authenticates TLS clients by DANE (draft-ietf-dance-client-auth
// section 8.2). It is safe for concurrent use.
type Server struct {
	opts  ServerOptions
	cache *tlsaCache
	base  *tls.Config
}

// NewServer returns a Server. opts.Resolver must be set and
// opts.Certificates must not be empty.
func NewServer(opts ServerOptions) (*Server, error) {
	if opts.Resolver == nil {
		return nil, errors.New("daneauth: ServerOptions.Resolver is required")
	}
	if len(opts.Certificates) == 0 {
		return nil, errors.New("daneauth: ServerOptions.Certificates is empty")
	}
	if opts.Policy != Required && opts.Policy != Optional {
		return nil, fmt.Errorf("daneauth: invalid policy %d", opts.Policy)
	}
	if opts.LookupTimeout <= 0 {
		opts.LookupTimeout = defaultLookupTimeout
	}
	s := &Server{opts: opts, cache: newTLSACache(opts.Resolver.LookupTLSA, 0, opts.now)}
	s.base = &tls.Config{
		Certificates: opts.Certificates,
		MinVersion:   tls.VersionTLS13,
		Time:         opts.now,
		// Tickets on a DANE connection get the deadline that
		// configForClient's DANESessionDeadline hook supplies; with no
		// hook (a caller removed GetConfigForClient), no ticket is issued.
		SessionTicketsDisabled: opts.DisableResumption,
		DANEClientAuth:         true,
		// Request, not require, a certificate under both policies, so
		// that a client sending none reaches VerifyConnection step 1 and
		// gets handshake_failure under Required (draft 8.2 step 3),
		// rather than the TLS stack's certificate_required.
		ClientAuth:         tls.RequestClientCert,
		GetConfigForClient: s.configForClient,
		// Fail closed: GetConfigForClient replaces this with the DANE
		// check. It runs only if a caller removed GetConfigForClient.
		VerifyConnection: func(tls.ConnectionState) error {
			return fmt.Errorf("daneauth: connection not set up by Server: %w", alertHandshakeFailure)
		},
	}
	return s, nil
}

// TLSConfig returns a copy of the server's base TLS config. Its
// GetConfigForClient installs the DANE check, so DANE authentication is
// enforced on any connection that uses it; but Result works only for
// connections made by Server or NewListener: a connection that uses the
// config directly gets Result == nil, so under Optional it cannot be told
// apart from an unauthenticated one, and it gets no session ticket bound
// to a ClientName. Use Server or NewListener.
// GetConfigForClient must not
// be replaced or removed: the copy's own VerifyConnection rejects every
// connection. Other changes to the copy are not seen by
// GetConfigForClient, which derives from the base config.
func (s *Server) TLSConfig() *tls.Config {
	return s.base.Clone()
}

// resultConn carries the AuthResult of a connection from VerifyConnection
// to Result.
type resultConn struct {
	net.Conn
	res atomic.Pointer[AuthResult]
}

// Server returns a TLS server connection over conn.
func (s *Server) Server(conn net.Conn) *tls.Conn {
	return tls.Server(&resultConn{Conn: conn}, s.base)
}

type listener struct {
	net.Listener
	s *Server
}

func (l *listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return l.s.Server(c), nil
}

// NewListener returns a listener whose Accept returns s.Server(c), as a
// *tls.Conn.
func (s *Server) NewListener(inner net.Listener) net.Listener {
	return &listener{Listener: inner, s: s}
}

// Result returns the AuthResult of c, or nil unless c's handshake has
// completed and c was made by Server or NewListener. VerifyConnection runs
// before the client's CertificateVerify is checked, so a result is only
// meaningful once the handshake has succeeded. Result blocks while a
// handshake on c is in progress.
func Result(c *tls.Conn) *AuthResult {
	if c == nil || !c.ConnectionState().HandshakeComplete {
		return nil
	}
	rc, ok := c.NetConn().(*resultConn)
	if !ok {
		return nil
	}
	return rc.res.Load()
}

// configForClient clones the base config and adds a VerifyConnection that
// runs the DANE check and stores its result on the connection.
func (s *Server) configForClient(hello *tls.ClientHelloInfo) (*tls.Config, error) {
	rc, _ := hello.Conn.(*resultConn)
	ctx := hello.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	cfg := s.base.Clone()
	cfg.GetConfigForClient = nil
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		res := s.verify(ctx, cs)
		if rc != nil {
			rc.res.Store(res)
		}
		// A ClientName that matches no dNSName in the certificate aborts
		// the connection whatever the policy (draft 8.2, after step 6).
		if res.Authenticated || (s.opts.Policy == Optional && !errors.Is(res.Err, dane.ErrNameMismatch)) {
			return nil
		}
		return failError(res, alertHandshakeFailure)
	}
	// A ticket binds the ClientName until SessionDeadline, and only for an
	// authenticated connection (draft 8.3). The fork calls this after
	// VerifyConnection and CertificateVerify, before HandshakeComplete is
	// set, so it reads the stored result rather than Result. A zero time
	// means no ticket.
	cfg.DANESessionDeadline = func(tls.ConnectionState) time.Time {
		if rc == nil {
			return time.Time{}
		}
		if res := rc.res.Load(); res != nil && res.Authenticated {
			return res.SessionDeadline
		}
		return time.Time{}
	}
	return cfg, nil
}

// failError builds the error that aborts a handshake, naming the client.
func failError(res *AuthResult, alert tls.AlertError) error {
	if res.ClientName == "" {
		return fmt.Errorf("daneauth: %s: %w", res.Reason, alert)
	}
	return fmt.Errorf("daneauth: client %q: %s: %w", res.ClientName, res.Reason, alert)
}

func (s *Server) logf(format string, args ...any) {
	if s.opts.Logf != nil {
		s.opts.Logf(format, args...)
	}
}

// fail records an unauthenticated outcome at step.
func (s *Server) fail(res *AuthResult, step int, reason string, err error) *AuthResult {
	res.Reason, res.Err = reason, err
	if err != nil {
		s.logf("daneauth: client %q: step %d: %s: %v", res.ClientName, step, reason, err)
	} else {
		s.logf("daneauth: client %q: step %d: %s", res.ClientName, step, reason)
	}
	return res
}

var lookupSentinels = []error{dane.ErrInsecure, dane.ErrNXDOMAIN, dane.ErrNoData, dane.ErrServFail, dane.ErrTimeout}

func lookupReason(err error) string {
	for _, e := range lookupSentinels {
		if errors.Is(err, e) {
			return "tlsa lookup: " + e.Error()
		}
	}
	return "tlsa lookup: " + err.Error()
}

// verify runs the steps of draft section 8.2 on a connection whose client
// Certificate has been received (see doc.go for the mapping).
func (s *Server) verify(ctx context.Context, cs tls.ConnectionState) *AuthResult {
	name := cs.DANEClientName
	res := &AuthResult{ClientName: name}

	// A resumed connection is authenticated as the ClientName bound to the
	// ticket, until the deadline the fork enforces (draft 8.3). The
	// allowlist is fixed for the life of the Server, so it is not checked
	// again, and there is no TLSA lookup.
	if cs.DidResume {
		res.Resumed = true
		if name == "" {
			return s.fail(res, 1, "resumed, no dane_clientid", nil)
		}
		res.Authenticated, res.Reason, res.SessionDeadline = true, "resumed", cs.DANESessionDeadline
		s.logf("daneauth: client %q: resumed, authenticated until %s", name, cs.DANESessionDeadline.UTC().Format(time.RFC3339))
		return res
	}

	// Step 1: the client must have sent dane_clientid.
	if name == "" {
		return s.fail(res, 1, "no dane_clientid", nil)
	}
	s.logf("daneauth: client %q: step 1: dane_clientid received", name)

	// Step 2: allowlist, before any DNS query.
	if !s.opts.Allowlist.Allows(name) {
		return s.fail(res, 2, "name not allowed", nil)
	}
	s.logf("daneauth: client %q: step 2: name allowed", name)

	// Step 3: DNSSEC-validated TLSA lookup at the ClientName, bounded and cached.
	lctx, cancel := context.WithTimeout(ctx, s.opts.LookupTimeout)
	rrset, expires, cached, err := s.cache.Lookup(lctx, name)
	cancel()
	res.Cached = cached
	if err != nil {
		return s.fail(res, 3, lookupReason(err), err)
	}
	res.RRset = rrset
	s.logf("daneauth: client %q: step 3: %d TLSA records (cached %v)", name, len(rrset.Records), cached)

	// Step 4: match the presented chain against the records.
	vres, err := dane.Verify(cs.PeerCertificates, rrset, dane.VerifyOptions{
		Role:          dane.RoleClient,
		Name:          name,
		AllowedUsages: s.opts.AllowedUsages,
		Roots:         s.opts.Roots,
	})
	res.Verify = vres
	if err != nil {
		reason := "no matching tlsa"
		if errors.Is(err, dane.ErrNameMismatch) {
			reason = "name mismatch"
		}
		if s.opts.Logf != nil && vres != nil {
			for _, r := range vres.Records {
				s.logf("daneauth: client %q: step 4: record %v: %s: %s", name, r.Record, r.Status, r.Detail)
			}
		}
		return s.fail(res, 4, reason, err)
	}

	// Step 5: authenticated. A session ticket may resume this identity
	// until the TLSA answer expires (draft 8.3). The deadline is rounded
	// down to the second, as the fork does, so a resumed connection
	// reports the same value.
	res.Authenticated, res.Reason = true, "authenticated"
	if !s.opts.DisableResumption {
		res.SessionDeadline = time.Unix(expires.Unix(), 0)
	}
	m := vres.Matched.Record
	s.logf("daneauth: client %q: step 5: authenticated by TLSA %d %d %d", name, m.Usage, m.Selector, m.MatchingType)
	return res
}
