# Testing guide

This is a runbook for exercising the prototype against real DNSSEC-signed
TLSA records. The unit tests (`go test ./...`) need no network. Everything
below is for live, interop-style testing.

The owner names used here (`dev1._device.huque.com`,
`dev1.dane-test.huque.com`) are suggestions. Substitute whatever names you
publish under.

## Prerequisites

- A DNSSEC-validating resolver that sets the AD bit in answers to you. The
  server requires AD on every TLSA answer and treats anything else as a
  lookup failure. Pass it as `host:port` (for example `127.0.0.1:53`).
- Binaries (from the repository root):

      go build -o /tmp/dc/ ./cmd/danecert ./cmd/daneserver ./cmd/daneclient
- A TLS certificate for the demo server. The client authenticates it with
  PKIX by default, so for a throwaway server make a self-signed one and
  pass it to the client with `-cafile`:

      mkdir -p testcreds
      openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -keyout testcreds/server.key -out testcreds/server.crt -subj /CN=localhost -days 30 \
        -addext subjectAltName=DNS:localhost

## 1. Generate client material

The examples keep all test credentials under `testcreds/` at the
repository root. That directory is in `.gitignore`, so private keys
cannot be committed by accident.

`danecert` writes `client.key` and `client.crt` (and `ca.key`/`ca.crt` for
a CA, and `chain.pem` for `issue`: the leaf followed by the CA) into the `-out` directory, and prints the TLSA record to publish on
stdout.

DANE-EE (usage 3, self-signed client certificate; the name need not appear
in the certificate, so an underscore name is fine):

    danecert ee -name dev1._device.huque.com -out testcreds/ee

prints a line like

    dev1._device.huque.com. IN TLSA 3 1 1 <sha256 of the SPKI>

DANE-TA (usage 2, certificate issued by a private CA):

    danecert ca -cn "Test Client CA" -out testcreds/ca
    danecert issue -ca testcreds/ca -name dev1.dane-test.huque.com -out testcreds/ta

prints a line like

    dev1.dane-test.huque.com. IN TLSA 2 0 1 <sha256 of the CA certificate>

The DANE-TA example uses a Format 3 (non-underscore) name because the
client certificate must carry the name as a SAN dNSName, and `issue`
refuses a name with an underscore label unless you pass
`-allow-underscore`. That flag is fine for a private CA.

## 2. Publish and check

Add the printed lines to the DNSSEC-signed zone, re-sign, then check
through the same resolver the tests will use:

    dig +dnssec TLSA dev1._device.huque.com @127.0.0.1
    dig +dnssec TLSA dev1.dane-test.huque.com @127.0.0.1

The header flags must include `ad`, and the answer must contain your
record. If `ad` is missing, the server will reject the client with
"tlsa lookup: ..." however good the record is.

## 3. Live Go tests

The live tests run an in-process `daneauth.Server` (policy Required) and a
client over loopback TCP, with your real resolver. They do nothing, and
touch no network, unless `DANECLIENT_LIVE=1`.

| Variable | Meaning |
|---|---|
| `DANECLIENT_LIVE` | `1` enables the tests |
| `DANECLIENT_LIVE_RESOLVER` | validating resolver `host:port`; required when enabled (the tests fail without it) |
| `DANECLIENT_LIVE_EE_NAME`, `_EE_CERT`, `_EE_KEY` | the DANE-EE name, `testcreds/ee/client.crt`, `testcreds/ee/client.key` |
| `DANECLIENT_LIVE_TA_NAME`, `_TA_CERT`, `_TA_KEY` | the DANE-TA name, `testcreds/ta/client.crt`, `testcreds/ta/client.key` |
| `DANECLIENT_LIVE_TA_CHAIN` | PEM file with the CA certificate to send (`testcreds/ca/ca.crt`) |

Each identity is optional: its test skips if its variables are unset.
File paths must be absolute (hence `$PWD` below): `go test` runs the
tests from inside `daneauth/`, so relative paths resolve there.
`TestLiveWrongKey` needs only the resolver and `EE_NAME`.

    DANECLIENT_LIVE=1 DANECLIENT_LIVE_RESOLVER=127.0.0.1:53 \
    DANECLIENT_LIVE_EE_NAME=dev1._device.huque.com \
    DANECLIENT_LIVE_EE_CERT=$PWD/testcreds/ee/client.crt DANECLIENT_LIVE_EE_KEY=$PWD/testcreds/ee/client.key \
    DANECLIENT_LIVE_TA_NAME=dev1.dane-test.huque.com \
    DANECLIENT_LIVE_TA_CERT=$PWD/testcreds/ta/client.crt DANECLIENT_LIVE_TA_KEY=$PWD/testcreds/ta/client.key \
    DANECLIENT_LIVE_TA_CHAIN=$PWD/testcreds/ca/ca.crt \
    go test ./daneauth/ -run Live -v

Expected: `TestLiveDANEEE` and `TestLiveDANETA` pass, with a logged
"authenticated <name>". `TestLiveResumeEE` connects twice with one
resuming client config and passes when the second connection resumes the
first one's session and is reported as authenticated and resumed.
`TestLiveWrongKey` presents the EE name with a fresh key and passes when
the client sees TLS alert 40 (handshake_failure). Without the variables
you see SKIP lines and PASS.

## 4. Demo server and client

Start the server (here the resolver is local; `-v` logs each
verification step):

    daneserver -listen 127.0.0.1:8443 -cert testcreds/server.crt -key testcreds/server.key \
      -resolver 127.0.0.1:53 -v

Routes: `/` (plain text status), `/whoami` (JSON detail of the
authentication result) and `/private` (403 unless DANE-authenticated).

Client, DANE-EE:

    daneclient -cafile testcreds/server.crt -cert testcreds/ee/client.crt -key testcreds/ee/client.key \
      -name dev1._device.huque.com https://localhost:8443/whoami

Client, DANE-TA: send the leaf and CA in one chain file, since `-cert`
takes a chain. `danecert issue` writes it as `chain.pem`:

    daneclient -cafile testcreds/server.crt -cert testcreds/ta/chain.pem -key testcreds/ta/client.key \
      -name dev1.dane-test.huque.com https://localhost:8443/whoami

The client prints the TLS version, cipher suite, whether the server sent
`dane_clientid` in its CertificateRequest (`dane_clientid_requested:`),
whether the connection resumed a session (`resumed:`), the
server-authentication outcome (`server_auth:`), then the HTTP status and
body.
`-server-auth` chooses how the server is authenticated: `pkix` (default),
`dane` (TLSA lookup at `_port._tcp.<host>` through `-resolver`) or
`insecure`.

The server asks for a client certificate (`RequestClientCert`) under both
policies. A peer that sends no certificate under `required` therefore gets
`handshake_failure` (40), as draft section 8.2 step 3 requires, not the TLS
stack's `certificate_required` (116). The CertificateRequest is the same on
the wire either way.

### What to expect

- Success: `/whoami` shows `"authenticated": true`, your `client_name`,
  `"reason": "authenticated"`, the TLSA `rrset` and a per-record
  `results` list. A second request within the TLSA TTL shows
  `"cached": true` (its `ttl` is still the record's original TTL).
  `/private` returns `hello, <name>`.
  With `-v` the server log has `step 1` to `step 5` lines per
  connection ending `authenticated by TLSA 3 1 1`, followed by
  `conn ... client_name="..." reason="authenticated" resumed=false
  session_deadline=...`.
- Failure under the default `-policy required`: every DANE failure,
  including no certificate and no `dane_clientid`, aborts the handshake
  with alert 40. The client prints `server sent TLS alert: ...` and exits
  non-zero. The server logs `conn ... handshake failed: ...` and the
  failing step (`no dane_clientid`, `name not allowed`, `tlsa lookup: ...`,
  `no matching tlsa`, `name mismatch`).
- Because TLS 1.3 clients finish their handshake before the server judges
  their certificate, the alert can surface on the first read rather than
  on connect. That is normal.

### Scenarios

1. **Wrong key.** Generate a second identity for the same name, with
   `-out testcreds/ee2`, and do not publish its record. Connect with it. Expect
   alert 40 and `no matching tlsa` in the server log.
2. **Optional vs Required.** Restart the server with `-policy optional`.
   A client with no certificate, or whose DANE check fails, now completes
   the handshake: `/` shows `authenticated: no` with the reason, and
   `/private` returns 403. The exception is a ClientName that does not
   match a SAN dNSName of the certificate (draft section 8.2): that
   aborts with alert 40 under both policies. Test it by publishing the
   same CA record at a second name, then sending that second name with
   `-name` while using the DANE-TA certificate issued for the first.
3. **Allowlist.** Add `-allow dev1.dane-test.huque.com` (exact name) or
   `-allow .huque.com` (that domain and everything below). A
   ClientName outside the list is rejected with `name not allowed`
   before any DNS query is made, which you can confirm by pointing
   `-resolver` at an address with nothing listening.
4. **Usages.** `-usages 2` accepts only DANE-TA records, so the EE
   identity should then fail with `no matching tlsa`.

### Session resumption

Resumption (draft section 8.3) is on in the server by default
(`-no-resume` turns it off). The client resumes only with `-resume`,
which makes the request twice on two TLS connections, closing the first
before the second:

    daneclient -resume -cafile testcreds/server.crt -cert testcreds/ee/client.crt \
      -key testcreds/ee/client.key -name dev1._device.huque.com https://localhost:8443/whoami

Expect `resumed: false` then `resumed: true`, and `200 OK` twice. In the
second `/whoami`, `"resumed": true`, `"reason": "resumed"`,
`"authenticated": true`, the same `client_name` and a `session_deadline`.
The server log line for it ends `reason="resumed" resumed=true
session_deadline=...`, and `-v` shows no `step 1` to `step 5` lines and
no TLSA query for it. With `-no-resume` on the server, the second
connection is `resumed: false` and goes through a full DANE check, but
its TLSA answer comes from the server's cache: `"cached": true`, and no
new TLSA query.

Resumption shows only within one `-resume` run. The client's session
cache is in memory, so separate `daneclient` invocations never share a
session, and each starts with a full handshake.

The deadline that applies is the expiry of the TLSA cache entry: the
remaining TLSA TTL from the lookup, capped at 3600s. The server's
`/whoami` `session_deadline` and its log line show it. Expiry of the
deadline, and the fallback to a full handshake with a new TLSA lookup,
can't be shown with the demo client; the unit tests cover them:
`TestServerResumeAfterDeadline` (daneauth) and the fork's tests of
expired tickets, and `TestServerResumeCachedDeadline` for a deadline
taken from a cached TLSA entry.

## Notes and limits

- HTTP/1.1 only. In handlers `r.TLS` is nil because of the TLS fork; use
  `daneauth.RequestResult(r)`.
- Session resumption is on by default in the server (`-no-resume`
  disables it) and off in the client unless `-resume` is given. The
  ClientName is bound to the ticket until the TLSA cache expiry. There is
  no post-handshake authentication (draft section 8.4), and early data
  works only over QUIC, as in upstream `crypto/tls`.
- The server accepts TLS 1.3 only.
