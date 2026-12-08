// Package daneauth provides server and client configuration for TLS client
// authentication with DANE (draft-ietf-dance-client-auth), built on
// github.com/shuque/daneclient/tls and github.com/shuque/dane/v2.
//
// # Server behaviour (draft section 8.2)
//
// TLS 1.3 only: NewServer sets MinVersion to TLS 1.3. The draft's steps
// map to the code as follows ("VerifyConnection step N" is the step
// numbering in Server.verify and its Logf lines):
//
//   - 1, request a certificate with an empty dane_clientid: NewServer
//     (DANEClientAuth, and ClientAuth RequestClientCert under both
//     policies); the fork builds the CertificateRequest.
//   - 2, receive the Certificate and its dane_clientid: the fork, which
//     exposes the name as ConnectionState.DANEClientName.
//   - 3, extract the name: a zero-length ClientName is rejected by the fork
//     with handshake_failure; an absent one, including no certificate at
//     all, is VerifyConnection step 1 ("no dane_clientid").
//   - 4, authorization rules, then the DNSSEC-validated TLSA lookup at the
//     ClientName: VerifyConnection step 2 (Allowlist, "name not allowed",
//     no DNS query) and step 3 (bounded by LookupTimeout, cached per TTL,
//     AD bit required by dane.Resolver; "tlsa lookup: ...").
//   - 5 and 6, match the records against the chain, any one record
//     sufficing, with digest agility: VerifyConnection step 4, dane.Verify
//     with RoleClient ("no matching tlsa").
//   - The ClientName must match a SAN dNSName where names are checked:
//     dane.Verify ("name mismatch"). This aborts with handshake_failure
//     under both policies, as the draft gives no policy escape.
//   - The name is made available to the application: Result and
//     AuthResult.ClientName, after VerifyConnection step 5
//     ("authenticated").
//
// Under Required, every VerifyConnection failure aborts with
// handshake_failure. Under Optional, the handshake completes with the
// client unauthenticated, except on a name mismatch, which always aborts
// with handshake_failure. Failures the fork detects itself (a malformed
// dane_clientid, or a bad CertificateVerify) send the fork's own alerts.
//
// TLSConfig returns a copy of the base config. Its GetConfigForClient
// installs the DANE check and must not be replaced; the copy's own
// VerifyConnection rejects every connection, so removing it fails closed.
// Result returns nil until the handshake has completed, because
// VerifyConnection runs before the client's CertificateVerify is checked.
//
// # Session resumption (draft section 8.3)
//
// The server issues TLS 1.3 session tickets unless
// ServerOptions.DisableResumption is set; a client resumes only with
// ClientOptions.Resume. The requirements map to the code as follows:
//
//   - Associate the authenticated ClientName with the resumption PSK: the
//     fork stores the ClientName in the ticket's session state, and
//     restores it as ConnectionState.DANEClientName on resumption. A
//     client that sent a ClientName but was not authenticated (under
//     Optional) gets no ticket, since the DANESessionDeadline hook that
//     configForClient installs returns zero for it.
//   - A resumed connection is authenticated as that ClientName:
//     Server.verify, when ConnectionState.DidResume is set
//     (AuthResult.Resumed, "resumed"), with no allowlist check and no DNS
//     query. A resumed connection with no ClientName comes from an
//     unauthenticated session and stays unauthenticated ("resumed, no
//     dane_clientid").
//   - Valid only for the TTL that remained on the TLSA RRset at
//     authentication: the deadline is the TLSA cache expiry, now + min(TTL,
//     3600s) for a fresh answer, or the entry's expiry on a cache hit,
//     rounded down to the second (AuthResult.SessionDeadline). A TTL of 0
//     gives no ticket.
//   - ticket_lifetime set accordingly: the fork sends the time left until
//     the deadline, capped at 7 days.
//   - Not authenticated after that time; decline the PSK instead: the fork
//     declines a ticket at or past its deadline, and the connection is a
//     full handshake in which the client is authenticated again.
//   - Tickets issued on a resumed connection don't extend the period: the
//     fork gives them the inherited deadline, and does not call the hook.
//
// Early data (0-RTT) is not offered: the fork accepts it only over QUIC.
package daneauth
