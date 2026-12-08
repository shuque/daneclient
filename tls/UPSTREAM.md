# Upstream

## Base version
go1.27.4 darwin/arm64

## Source path
/usr/local/go/src/crypto/tls

## Commit history

1. Pristine copy of `crypto/tls` (plus `internal/fips140tls` and
   `testdata/`) from go1.27.4. Does not build outside GOROOT.
2. De-internalization: std-internal imports replaced with local shims (below),
   `//go:linkname` directives removed, BoringCrypto support removed. No
   feature changes. Builds outside GOROOT; upstream tests pass.
3. `dane_clientid` (ExtensionType 63, draft-ietf-dance-client-auth): wire
   encoding in CertificateRequest and Certificate (leaf entry), then the
   handshake behaviour and public API below.
4. Session resumption with `dane_clientid` (draft section 8.3): the
   ClientName and a deadline are carried in TLS 1.3 server session state,
   restored on resumption and enforced when a ticket is issued or redeemed
   (see "Session resumption" under Departures).

## Shims

All shims live under `tls/internal/` (module path
`github.com/shuque/daneclient/tls/internal/...`).

| Upstream import | Replacement | Reason |
|---|---|---|
| `crypto/internal/fips140/tls13` | `internal/tls13` | Copy of upstream, using public `crypto/hkdf` (panics on its error return, which cannot occur for crypto/tls inputs) and `encoding/binary` |
| `crypto/internal/fips140/tls12` | `internal/tls12` | Copy of upstream, using public `crypto/hmac`; FIPS 140-3 service-indicator (`RecordNonApproved`) calls dropped |
| `crypto/internal/fips140/aes/gcm` | `internal/gcm` | `NewGCMForTLS12`/`NewGCMForTLS13` are `cipher.NewGCM`; upstream's GCM nonce-uniqueness assertions under `fips140=on` are not reproduced; output is unchanged in correct operation |
| `crypto/internal/fips140/aes` (`fipsaes`) | (removed) | `cipher_suites.go` passes the `cipher.Block` from `aes.NewCipher` directly instead of `aes.(*fipsaes.Block)` |
| `crypto/internal/boring` | `internal/boring` | Stub: `const Enabled = false`, `Unreachable()` no-op, `NewGCMTLS`/`NewGCMTLS13` panic. BoringCrypto is not supported |
| `internal/godebug` | `internal/godebug` | Stub: `Value()` always returns `""` (unset, so upstream defaults apply); `IncNonDefault()` no-op. Affects `tlsmlkem`, `tlssecpmlkem`, `tlssha1`, `tlsmaxrsasize`, `fips140ems` |
| `internal/byteorder` | `internal/byteorder` | `BEUint16`, `LEUint32`, `LEPutUint64` over `encoding/binary` |
| `internal/cpu` | `golang.org/x/sys/cpu` (imported as `cpu`) | Same field names (`X86.HasAES`, `ARM64.HasPMULL`, `S390X.HasAESCTR`, ...) |
| `crypto/tls/internal/fips140tls` | `internal/fips140tls` | Verbatim copy; uses only public APIs, so `GODEBUG=fips140=on` behaves as upstream |
| `vendor/golang.org/x/crypto/...` | `golang.org/x/crypto/...` v0.59.0 | Ordinary module dependency (`cryptobyte`, `chacha20poly1305`) |
| `internal/testenv` (tests) | `internal/testenv` | Test-only: `SetGODEBUG` (as upstream, but skips the test if it sets one of the fork's stubbed godebug settings), `MustHaveSource` (no-op except on ios), `MustHaveExternalNetwork` (as upstream) |
| `crypto/internal/cryptotest` (tests) | `internal/cryptotest` | Test-only: `MustMinimumFIPS140ModuleVersion`, as upstream but using public `crypto/fips140.Version` |
| `crypto/internal/rand` (tests) | (removed) | Only used by `benchmarkHandshakeServer` to install a deterministic rand source; that benchmark now `b.Skip`s |

`//go:linkname` directives removed (with their `_ "unsafe"` imports):
`cipherSuitesTLS13`, `aeadAESGCMTLS13` (cipher_suites.go),
`errNoCertificates` (common.go), `defaultCipherSuitesTLS13`,
`defaultCipherSuitesTLS13NoAES` (defaults.go). The "hall of shame" comments
above them are kept.

## Removed files

Removed in commit 1:
- `fipsonly/` (Go+BoringCrypto FIPS-only mode)

Removed in commit 2:
- `bogo_shim_test.go`, `bogo_shim_unix_test.go`, `bogo_shim_notunix_test.go`,
  `bogo_config.json` (BoGo shim; needs internal packages and an external
  BoringSSL checkout). The `-bogo-*` flags and the `bogoMode` branch in
  `TestMain` (handshake_test.go) went with them.
- `fips140_test.go` (FIPS 140-3 / BoringCrypto policy tests; needs
  `crypto/internal/boring`, `RerunWithFIPS140Enabled` and other internal test
  helpers). Its `isFIPSVersion` helper, still used by tls_test.go, is copied
  to the new `fips140_helpers_test.go`; the `testConfigFIPS140.KeyLogWriter`
  line in `runMain` is removed.
- `link_test.go` (linker dead-code test; builds programs against GOROOT
  `crypto/tls`, meaningless for the fork)
- `defaults_boring.go` (`//go:build boringcrypto` policy lists; BoringCrypto
  is not supported). The `//go:build !boringcrypto` constraint is dropped from
  `defaults_fips140.go`, so it is always built.

## Skipped tests

- `TestSignatureSelection` subtests 1, 8, 16, 17 (auth_test.go): set
  `GODEBUG=tlssha1=1`, which the godebug stub ignores.
- `TestHandshakeMLKEM/GODEBUG_tlsmlkem=0`,
  `TestHandshakeMLKEM/GODEBUG_tlssecpmlkem=0`,
  `TestHandshakeMLKEM/CurvePreferences_override_GODEBUG` (tls_test.go): set
  `tlsmlkem=0` / `tlssecpmlkem=0`, which the godebug stub ignores.
- `BenchmarkHandshakeServer` (handshake_server_test.go): needs
  `crypto/internal/rand.SetTestingReader` for a deterministic server.

These skips come from the `testenv.SetGODEBUG` stub, except the benchmark.
All recorded-transcript tests (`TestHandshakeClient*`,
`TestHandshakeServer*` replaying `testdata/`) run and pass.

## Departures

Beyond the de-internalization above, all in TLS 1.3 except the VerifyConnection alert change, which applies to TLS 1.2 too. The code lives in
`dane.go`, with small hooks in the upstream files, except for session
resumption: its logic is inline in `handshake_server_tls13.go`
(`checkForResumption`, `sendSessionTicket`) and in `ticket.go` (the
session state encoding).

- Public API: `Config.DANEClientAuth`, `Config.DANEClientName`,
  `Config.DANESessionDeadline` (server hook),
  `ConnectionState.DANEClientName` (server; set before `VerifyConnection`
  runs, and restored from the PSK on resumption),
  `ConnectionState.DANESessionDeadline` (server) and
  `ConnectionState.DANEClientIDRequested` (client). `Config.Clone` copies
  the three `Config` fields.
- Server, TLS 1.3, client certificate requested, `DANEClientAuth`: the
  CertificateRequest carries an empty dane_clientid.
- Server: dane_clientid in a ClientHello (even when `DANEClientAuth` is false), including the second ClientHello
  after a HelloRetryRequest, is `illegal_parameter`.
- Server: dane_clientid in the client Certificate when our CertificateRequest
  did not advertise it is `unsupported_extension`; with a zero-length name or
  a name failing `validClientName` it is `handshake_failure`. These checks run
  before `processCertsFromClient` and `VerifyConnection`, so a bad name causes
  no DNS work. Otherwise the name is exposed in `ConnectionState`. An empty
  client Certificate carries no extension and leaves the name empty.
- Client: sends dane_clientid on the leaf entry when the CertificateRequest
  advertised it, `DANEClientName != ""` and a certificate is sent. The client
  does not run `validClientName` (so interop tests can send bad names); the
  only check is the 255-octet wire limit.
- Client: dane_clientid in the server's Certificate is
  `unsupported_extension`. In ServerHello, HelloRetryRequest,
  EncryptedExtensions or NewSessionTicket it is `illegal_parameter`
  (RFC 8446 section 4.2).
- `RemoteAlert(err)` (dane.go) extracts the alert a peer sent from the error.
- Under QUIC a `VerifyConnection` error wrapping a non-fatal `AlertError` is
  reported as-is by the QUIC layer; the fallback to `bad_certificate` applies
  to TCP only.
- Server test hook `testingDANEServerExt` (bitmask) puts dane_clientid in a
  chosen server message; copied by `Clone`.
- Duplicate dane_clientid in the leaf CertificateEntry is a decode error
  (RFC 8446 section 4.2). A duplicate in CertificateRequest is ignored.
- CertificateRequest with a non-empty ClientName is a decode error. This is my
  (Shumon's prototype) call; the draft is silent.
- `VerifyConnection` errors: at every call site (client and server, TLS 1.2
  and 1.3) an error wrapping an `AlertError` (found with
  `errors.AsType[AlertError]`) selects the alert sent; otherwise
  `bad_certificate` as upstream. Non-fatal alerts (close_notify,
  user_canceled, no_renegotiation) are replaced by `bad_certificate`.
- Session resumption (draft section 8.3), TLS 1.3 server only. No wire
  change except the value of `ticket_lifetime`.
  - Encoding: `SessionState` has private fields `daneClientName`
    (lowercase; `""` means unbound) and `daneDeadline` (UNIX seconds).
    `Bytes()` appends `opaque dane_client_name<1..2^8-1>; uint64
    dane_deadline` after the upstream fields, only for a bound state, so an
    unbound state (every non-DANE connection, and the OpenSSL replay
    goldens) encodes byte-for-byte as upstream. `ParseSessionState` reads
    the trailer if bytes remain, and rejects an empty or invalid name, a
    zero deadline, truncation or trailing bytes.
  - Hook: `Config.DANESessionDeadline func(ConnectionState) time.Time` is
    called by `sendSessionTicket` (shared by TCP and
    `QUICConn.SendSessionTicket`) on a full handshake with a ClientName. Its
    value is rounded down to the second at once. A nil hook, or a rounded
    value not after now, means no ticket (and no error). On a resumed
    connection with a ClientName the inherited deadline is used and the
    hook is not called, so chained tickets never extend it. The deadline is
    exposed as `ConnectionState.DANESessionDeadline` (set before
    `WrapSession` is called, so it sees the final state, and put back if
    no ticket is sent, e.g. when `WrapSession` fails; over QUIC,
    `SendSessionTicket` then returns the error with the connection still
    up).
  - Lifetime: for a bound ticket, `ticket_lifetime = min(7 days, deadline -
    now)`, truncated to whole seconds; under one second, no ticket.
    Connections with no ClientName keep upstream's 7 days.
  - Redemption (`checkForResumption`): two skips (`continue`) next to
    upstream's, before `quicResumeSession` and the binder check: a bound
    state at or past its deadline, and a bound state on a server without
    `DANEClientAuth` (like upstream's skip of a ticket with client
    certificates under `NoClientCert`). No alert; with no other identity
    accepted, it is a full handshake with a fresh CertificateRequest. On
    acceptance the ClientName and deadline are restored next to
    `peerCertificates`, so `VerifyConnection` sees them.
  - Upstream's check of the stored leaf's `NotAfter` still applies, so an
    expired DANE-EE certificate falls back to a full handshake. RFC 7671
    ignores DANE-EE expiry, so this is conservative and harmless; it is
    left unchanged.
  - 0-RTT is supported, as upstream, only over QUIC; there a bound ticket
    is issued under the same rules, and early data is attributed to the
    bound ClientName.
- Unexported test hooks on `Config`: `testingForceDANEExt` (client sends the
  extension on the leaf with exactly `DANEClientName`, even if empty or not
  requested) and `testingDANEInCH` (client adds extension 63 to its
  ClientHello) and `testingDANEInCH2` (only in the second ClientHello). All
  are copied by `Clone`.

Modified upstream tests:
- `tls_test.go`: `TestCloneNonFuncFields` lists the new Config fields
  (`DANEClientAuth`, `DANEClientName`, `DANESessionDeadline` and the
  unexported hooks), and `TestCloneFuncFields` checks that
  `DANESessionDeadline` is cloned.
- `handshake_messages_test.go`: `SessionState.Generate` also produces
  DANE-bound server states, and `TestMarshalUnmarshal`'s no-prefix-parses
  check exempts the one prefix of a bound state that drops exactly the
  DANE trailer (it parses as the unbound state; harmless, since tickets
  are sealed).

## Known limitations

- GODEBUG settings owned by crypto/tls (`tlsmlkem`, `tlssecpmlkem`,
  `tlssha1`, `tlsmaxrsasize`, `fips140ems`) are ignored; upstream defaults
  always apply. Settings owned by other std packages (e.g. `rsa1024min`)
  still work.
- BoringCrypto (`GOEXPERIMENT=boringcrypto`) and `crypto/tls/fipsonly` are
  not supported.
- `certificates_test.go` is left as upstream, which is not gofmt-clean
  (`TestGenerateCertificates` compares it byte-for-byte with generated
  output).
- No post-handshake authentication (draft section 8.4); Go has none.
- No 0-RTT over TCP (as upstream); early data exists only over QUIC.
- Under `GODEBUG=fips140=only`, AES-GCM cipher suites panic, because public
  `cipher.NewGCM` returns an error there and the fork has no FIPS-only path.
- The godebug stub also ignores `//go:debug` directives and the consumer's
  go.mod go-version defaults. The fork always behaves as current Go defaults.
