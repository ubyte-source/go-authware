# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 2.x (`github.com/ubyte-source/go-authware/v2`), latest release | :white_check_mark: |

## Fix Releases

Every security fix ships as a patch release of the supported major
version, together with a GitHub Security Advisory naming the affected
version range, so that `govulncheck` and Dependabot flag older pins. The
same change set bumps the known consumers of the library to the fixed
release.

## Reporting a Vulnerability

1. **Do not** open a public GitHub issue.
2. Use GitHub's private vulnerability reporting (Security, Report a
   vulnerability).
3. Include a description, steps to reproduce and the impact.
4. Receipt is acknowledged within 48 hours, with a fix timeline.

## Threat Model

go-authware sits between an HTTP server and untrusted clients, and calls
identity providers (JWKS, discovery, token endpoints), login endpoints and
cloud metadata services. It defends against:

- Forged, expired or mis-addressed tokens, and ID tokens presented as access
  tokens, by their marks or by a setting that tells them apart.
- Algorithm confusion (`alg=none`, HMAC keyed with a public key, alg and
  key type mismatch) and key injection through JOSE headers.
- Hostile or compromised discovery documents steering fetches or
  credentials elsewhere (off-origin endpoints, redirects, userinfo URLs).
- An outbound credential or body following a redirect.
- A request for one tenant signed with the session of another, and an account
  locked out by logins that repeat a refused one.
- Configurations that silently disable or never match a check.
- Plaintext transport of signing material and client credentials.
- Timing side channels in secret comparison.
- Header and log injection through attacker-controlled claims.
- Callers that cannot be told apart: a token that names no subject, and a
  subject or a scope that a header line would alter.
- Resource exhaustion through oversized tokens, bodies or nested JSON.
- Replayed signed requests.
- Open redirects and parameter smuggling through the authorization server
  facade.
- Secrets leaking through logs, `fmt` or JSON encoding.

## Implemented Defenses

- **Outbound URL policy.** An issuer that is fetched, JWKS, discovered endpoints,
  facade upstream and `cred` token and login URLs must be `https`, or `http` to
  `localhost`, `127.0.0.0/8` or `::1`, and must not carry userinfo. Only `cred`
  cloud metadata endpoints may also be plain `http` to a link-local address or
  `metadata.google.internal`. Every outbound client is a copy of the configured
  one that refuses redirects, so the checked URL is the one contacted; where
  `HTTP_PROXY` is set, `NO_PROXY` must name the host of a cloud metadata service.
  An error of the policy names no more of the URL it refuses than its scheme and
  host. `CheckOutboundURL` applies the same policy to a service's own URLs.
- **Outbound signing.** `cred.NewTransport` sends no request that follows a
  redirect: the client that follows one gets `cred.ErrRedirect`, so neither the
  credential nor the body reaches the redirect's target.
- **Fail-closed configuration.** `New` refuses a setting in the section of a
  mode other than the selected one, a bearer token or API key that cannot
  travel in a header, a `PublicURL` that is not a canonical origin (lower
  case, no default port) and an mTLS subject that admits no header value or
  is not written as `pkix.Name.String` renders it, with the value of a
  dotted type as `#` and the hex of its DER on every Go version.
- **Discovery pinning.** The discovered `issuer` must equal the configured
  issuer exactly, and `jwks_uri`, `authorization_endpoint` and
  `token_endpoint` must share the issuer's scheme, host and port: the case
  of ASCII letters aside, a host is the same only when it is spelled the
  same, since punycode keeps apart letters that Unicode folds together.
- **Strict JWT parsing.** Tokens over 16 KiB are refused before decoding;
  segments are strict base64url; header and payload are UTF-8 JSON objects
  without duplicate members or lone surrogate escapes, nested at most 32
  levels; `crit` rejects the token; `jku`, `x5u`, `jwk` and `x5c` are never
  used.
- **Algorithm binding.** One table binds each accepted alg (RS, PS, ES,
  EdDSA, and HS in HMAC mode only) to its key type, curve and hash. JWKS
  mode refuses HS*, HMAC mode refuses everything else and an HS alg whose
  hash is longer than the secret, a JWK `alg` must equal the token `alg`,
  ECDSA signatures must be fixed-length R||S on the pinned curve and PSS
  salts must equal the hash length.
- **Key hygiene.** JWKS keys are skipped unless usable for verification:
  RSA 2048 to 8192 bits with an odd exponent from 3 to 2^31-1, EC points on
  P-256, P-384 or P-521 with full-length coordinates, Ed25519 keys of
  32 bytes, of which nothing else is checked, `use` absent or `sig`,
  `key_ops` absent or containing `verify`. A token needs exactly one
  compatible key, among those of its `kid` when it has one; a key that the
  set lists twice is one.
- **Claim policy.** `iss` exact, `aud` required, `exp` required with
  `ClockSkew`, `nbf` and `iat` bounded, time claims numbers from 0 to 2^53,
  `at_hash` or `c_hash`, or `nonce` without any of `scope`, `scp` or
  `roles`, refused as ID tokens, `RequireAccessTokenType` for `at+jwt`. An
  ID token without those marks carries the ID of its client as `aud` and
  neither `scope` nor `scp`: an `Audience` other than that ID, a
  `RequiredScopes` entry or `RequireAccessTokenType` refuses it. The
  facade's clients receive ID tokens of its `ClientID`, so `New` refuses
  that ID as `Audience` unless `RequiredScopes` or `RequireAccessTokenType`
  is set.
- **Subject and scopes.** Every identity a Gate returns outside `ModeNone`
  has a subject that is a header value, with no control byte but an inner
  tab and no space or tab at either end, and scopes that are scope tokens. A
  token names its subject in `sub`, `client_id` or `azp` and is refused
  without one, with one that is no header value, or with a scope that is no
  scope token; the static modes report `static-bearer` or `static-apikey`,
  and mTLS a matched name, the DN a pinned key's verified chain proves, or
  the pin. `CheckHandler` sends both as the identity holds them.
- **Key availability.** Key and issuer metadata fetches are single-flighted,
  detached from the caller and bounded by `FetchTimeout`. Stale keys and
  metadata are served while fetches fail until 24h after their fetch, so a
  `KeysCacheTTL` of 24h or more serves nothing stale. An empty key set is a
  failed fetch, so a key withdrawn by one is trusted until then; a token
  waits for a fetch that is due, `FetchTimeout` at most, also when a stale
  key could verify it. Failed fetches back off for 30s, and a missing key
  forces at most one refresh every 30s, which the tokens that need the key
  wait for. Unavailable keys answer 503 with `Retry-After`, never a
  verification bypass, and so does a missing key when its forced refresh
  fails or a failed fetch backs off; `Config.ErrorLog` receives every failed
  fetch, also while stale values are served.
- **Constant-time comparison.** Bearer tokens and API keys compare SHA-256
  digests with `crypto/subtle`, once the `Authorization` scheme matched as
  an ASCII token; HMAC signatures, replay MACs and `secret.Value.Equal` are
  constant time.
- **Header and log injection.** Challenge parameters are quoted-string
  escaped and control bytes blanked; the subject and the scopes that
  `CheckHandler` sends hold no line break, and its answers are
  `Cache-Control: no-store`. Error bodies are fixed words; client-visible
  error descriptions are fixed texts.
- **Facade.** `/authorize` validates `redirect_uri`, `response_type=code`
  and an S256 PKCE challenge before redirecting, and answers anything else
  with 400 JSON instead of a redirect. Repeated parameters and request
  objects are refused, only an allowlist of parameters is relayed with
  `client_id` pinned, so client secrets, assertions, `audience` and `claims`
  never reach the issuer, scopes of other resources and malformed scopes are
  refused, a scope prefix or upstream resource that is not well formed is a
  configuration error, `/token` accepts only the code (with a well-formed
  `code_verifier`) and refresh grants, with a valid `redirect_uri` when one
  is sent, and responses carrying credentials are `no-store`. Upstream PKCE
  enforcement remains recommended, since codes can be obtained from the
  upstream authorization endpoint directly.
- **Metadata origin.** Protected resource and authorization server
  metadata take their origin from `PublicURL`, or from the request with
  `X-Forwarded-Proto` trusted only when `TrustForwardedProto` is set;
  request-derived documents are `private` and vary by host and scheme.
- **mTLS.** Subjects match only on a chain verified by the TLS layer, and a
  subject repeating its common name or serial number, of which `pkix.Name`
  keeps only the last, matches nothing. SPKI pins bind the key itself; a pin
  reports the DN of a verified chain only when the subject repeats neither
  and that DN is a header value, else `sha256/<base64 pin>`, never a
  self-asserted or ambiguous DN, so `HasSubject` and `X-Auth-Subject` cannot
  be spoofed through a pinned key. A refused certificate gets 403 without a
  challenge.
- **Secrets.** A non-zero `secret.Value` renders as `***` through `fmt`,
  `log/slog`, JSON and text encoding, the zero Value as nothing, but `fmt`
  prints its type for `%T` and the address it holds, never the secret, for
  `%p`, for `%w` and inside an unexported field; `NewRedactor` and
  `RedactHeader` mask sensitive log attributes and headers, and `NewRedactor`
  logs URLs without their password or the values of credential parameters of a
  query, a fragment or a query inside one, URL-valued headers (`Location`,
  `Content-Location`, `Referer`) included, and requests and responses as
  method or status, masked URL and masked header; `cred.Token` logs only its
  type and expiry. The error text of a token, login, metadata or key request
  whose send, read or close fails names its URL without the query and holds no
  word of an answer that net/http cannot parse. That of a login quotes no
  answer. Of an answer that is not 2xx, that of a key or issuer metadata
  request quotes only the OAuth error code, and that of a token or metadata
  service request the code and the description; if the request went out with a
  query, each ends at a `?` past an XML declaration or at a `name=` of that
  query, so a key that the answer repeats with neither before it is quoted. Of
  a refused 2xx answer, both quote up to 256 characters of the value at fault,
  such as a `kty`, an issuer or a `token_type`.
- **Anti-replay.** `replay` binds method, host, request URI, body digest,
  timestamp and nonce under HMAC-SHA256, checks the MAC before recording
  the nonce and the window again after it, so a replay whose body outlasts
  the nonce's record is refused, and its memory store fails closed when
  full instead of evicting live nonces. The window and the store follow the
  wall clock: one set back admits again a request whose nonce the store has
  dropped, so let the time service slew it. A memory store starts empty
  with its program, so a request captured before a restart passes once more
  until its window ends, and the verifiers that share a store take one
  window, since a longer one admits a request whose nonce another let
  expire.
- **Refresh token rotation.** `cred.NewRefreshToken` serializes exchanges
  and saves a rotated refresh token before returning the access token,
  refusing the answer for another member or presenting it; while the store
  fails to save it, exchanges return no token.
- **Login sessions.** `cred.NewLogin` opens one session for each tenant and
  never moves it to another, refuses an answer whose `TenantEcho` names
  another tenant, and keeps no cookie jar, so no login presents the session
  of the one before. Its body holds the credentials and the name of the
  tenant as JSON or a form writes them, so none of them changes the rest of
  it. A refused login is followed by one to the last other tenant that
  opened, which tells a wrong tenant from wrong credentials. A tenant refused
  alone waits alone; past four that never opened, and one more every 30s, the
  others that never opened wait too, and those that have opened do not while
  they keep their place among the 1024. After two refusals in a row, three in
  a signer that has opened none, every login waits, for up to 256 minutes,
  which makes at most four refusals in 30 minutes for each signer while no
  login opens. Until a tenant has opened, a login without one takes the place
  of the last that opened, so a server that refuses it leaves a mistyped
  tenant looking like refused credentials. A server that locks an account
  after fewer refusals still can, and so can one that counts wrong tenants
  against it. No error text and no log line of the module holds the body or a
  header of a login, nor a word of its answer; the net/http error it wraps
  quotes a line it cannot parse.
- **Strict JSON.** Every token response, login answer read for a member,
  OAuth error body, metadata document, JWKS, JWT, client registration
  request and secrets file meets one strict rule of
  [go-jsonfast](https://github.com/ubyte-source/go-jsonfast), checked in
  one pass: invalid UTF-8, lone surrogate escapes, a member name repeated
  in any object, trailing data and nesting beyond 32 levels are refused. An
  error body of a `cred` token endpoint or cloud metadata service that is
  not a strict OAuth error object is kept as the description; code and
  description are cut to 256 bytes. Production code does not import
  `encoding/json` or `unsafe`.

## Operational Limits

| Parameter | Limit |
|---|---|
| JWT length | 16 KiB |
| JWKS body | 1 MiB |
| Reasons a refused JWKS keeps for its unusable keys | those of the first 3, and the count of all |
| Discovery document | 256 KiB |
| JSON nesting | 32 levels |
| Facade `/register` and `/token` request bodies | 64 KiB |
| Facade `/token` `code_verifier` | 43 to 128 unreserved characters |
| Token endpoint response (`cred`, facade relay), login answer (`cred.NewLogin`) | 1 MiB |
| Cloud metadata response | 1 MiB |
| Token endpoint, login, metadata and discovery error answer read (`cred`, root) | 4 KiB |
| `cred.NewTransport` 401 answer drained before its retry | 4 KiB |
| Token endpoint error code and description kept | 256 bytes each; none of a login |
| Refused value of a token, a JWK, the issuer metadata or a token answer that an error quotes | 256 characters |
| Tenant of a login (`cred.CheckTenant`) | 1 to 256 bytes of UTF-8 |
| Tenants whose login session is kept (`cred.NewLogin`) | 1024 sessions |
| Logins that wait for the one that runs | a queue of 1024, each for `Timeout` at most |
| Headers that carry a login session | 64 KiB of values |
| Wait of a tenant denied alone | 2 min after a 429 and after its first refusal in a row, 32 min after its second and third, then doubled at every second one more up to 256 min |
| Tenants that never opened denied alone before another of them waits | 4 at once, and one more every 30s |
| Wait of every login after refused credentials | 2 min after the second refusal in a row, 32 min after the third and fourth, then doubled at every second one more up to 256 min; one refusal more in a signer where no login has opened |
| Wait of every login after one answered with 429 | 1s, doubled at each further one up to 256 min, and never less than after a refusal in its place |
| Longer wait of a tenant denied since it last opened | as long as the wait of every login, up to 2 min |
| Token lifetime | `expires_in` positive, clamped to 1ns to 1 year; an absolute expiry positive and capped at 1 year from now |
| Bearer token, API key, replay key | at least 32 bytes |
| HMAC secret | at least 32 bytes; 48 for HS384, 64 for HS512 |
| Clock skew (`ClockSkew`) | 30s default |
| Key cache TTL (`KeysCacheTTL`) | 5m default |
| Fetch timeout (`FetchTimeout`, `Timeout` of each `cred` source) | 10s default |
| Stale keys and issuer metadata served while fetches fail | until 24h after their fetch |
| Backoff after a failed key or metadata fetch, a failed `cred.CachedSource` refresh, or a login without an answer or answered with 5xx | 30s; after a refresh, until the cached token expires when that comes first |
| Forced key refresh interval | 30s minimum |
| Token of a `cred.CachedSource`, session of a tenant (`cred.NewLogin`) dropped after a 401 | one every 30s |
| Time claims | 0 to 2^53 seconds |
| RSA modulus | 2048 to 8192 bits |
| RSA exponent | odd, 3 to 2^31-1 |
| EC curves | P-256, P-384, P-521 |
| `replay` body read | 1 MiB |
| Secrets file (`secret.File`) | 1 MiB, a regular file |
| `cred.NewSigV4` signed body | 1 MiB; `UnsignedPayload` (S3 services) above |
| `replay` window | 1s to 1h, 5m default |
| `replay.NewMemoryStore` capacity | at least 1 live nonce; a full store fails closed |
| `replay` canonical input kept between calls | 4 KiB per pooled state; a larger buffer is dropped |
| `cred.NewCachedSource` refresh skew | 30s default, at most half the token lifetime |

## Continuous Verification

- `make ci` runs every gate below but CodeQL and fuzzing, and the workflows
  run the same Makefile targets.
- `make modcheck` (`go mod download`, `go mod verify`, `go mod tidy -diff`),
  `make vet`, `make test` (the tests with `-shuffle=on` and their allocation
  counts), `make cover` (the tests with `-race` and `-shuffle=on`, failing
  below 100% statement coverage) and `make bench-smoke` (100 iterations of
  every benchmark) on Go 1.25.14 and Go 1.27.5 (`test.yml`).
- `golangci-lint` v2.16.0, built with Go 1.27.5 (`lint.yml`, `make lint`),
  with the repository `.golangci.yml`: every linter of its enable list and the
  `gofmt` and `goimports` formatters, `gosec` included, test files linted. The
  `depguard` rule `production` denies `encoding/json` and `unsafe` to the
  production files, the `gomodguard_v2` allowlist admits go-jsonfast alone,
  and `depguard` and `gomodguard_v2` block assertion libraries. govet runs
  every analyzer but `fieldalignment`, since fields keep the order of their
  role and no reorder shrinks a production struct. `revive` runs every rule:
  `add-constant` lets code count with 0, 1 and 2 and leaves the literals of
  tests alone, and `unhandled-error` skips the prints of the examples and the
  writes to a `strings.Builder`, which never fail. `wrapcheck` lets pass the
  errors of the internal packages, which wrap them with their context or in
  the sentinel the caller passes, and those a decorator forwards from its
  delegate. Every `nolint` directive names its linter and gives a reason.
- `deadcode -test` v0.54.0 (`lint.yml`, `make deadcode`): no function that
  neither a test nor an entry point reaches.
- Every action is pinned by commit with its version, and every workflow has
  top-level permissions no wider than `contents: read` (CodeQL's in
  `security.yml`), no `pull_request_target` trigger and checkouts without
  persisted credentials.
- `govulncheck` v1.11.0 and CodeQL with the `security-and-quality` suite
  (`security.yml`).
- Native fuzzing (`fuzz.yml`, weekly, and `make fuzz`) over every `Fuzz`
  function in the module, listed by `make fuzz-list`: token parsing
  (`FuzzParseJWS`, `FuzzParseHeader`, `FuzzSplitJWS`, `FuzzAppendSegment`),
  signatures of every algorithm against the standard library
  (`FuzzVerifySignature`), key sets (`FuzzParseJWKS`), claims
  (`FuzzClaimPolicyValidateClaims`, `FuzzDecodeClaimValue`), end-to-end
  validation (`FuzzOAuthAuthenticatorValidateToken`), the check answer of any
  subject and scope (`FuzzGateCheckHandler`), the Authorization header
  (`FuzzAuthorizationCredential`), `X-Forwarded-Proto` (`FuzzForwardedProto`),
  the `X-Original-URI` request target (`FuzzOriginalPath`), mTLS subject names
  and the subject of a pinned key (`FuzzSubjectDN`, `FuzzMTLSAuthenticator`),
  discovery documents (`FuzzFetchMetadata`), the facade authorization
  redirect, token relay, upstream token answers and client registration
  (`FuzzFacadeServeAuthorize`, `FuzzFacadeServeToken`,
  `FuzzFacadeServeTokenUpstreamAnswer`, `FuzzFacadeServeRegister`), header
  sanitizing (`FuzzSanitizeHeaderValue`), the environment list splitter
  (`FuzzSplitList`), the strict JSON objects (`FuzzIterate`), the outbound URL
  policy (`FuzzCheck`), the zones of IPv6 hosts (`FuzzSplitZone`), outbound
  body digests (`FuzzDigesterDigest`), token and error answers
  (`FuzzParseTokenResponse`, `FuzzErrorMembers`, `FuzzParseMSIResponse`,
  `FuzzParseIDToken`, `FuzzParseAccessToken`, `FuzzParseEpoch`), the header
  templates, bodies and answers of logins (`FuzzParsePieces`, `FuzzLoginBody`,
  `FuzzSplitBody`, `FuzzLoginAnswerMember`), SigV4 signing
  (`FuzzSigV4SignHost`, `FuzzSigningHost`, `FuzzCanonicalHeaders`,
  `FuzzCanonicalQuery`, `FuzzAppendQueryComponent`, `FuzzAWSEncodePath`),
  secrets files (`FuzzDecodeFile`), replay signing and verification
  (`FuzzAppendHost`, `FuzzAppendRequestURI`, `FuzzVerifierVerify`), and the
  JSON documents and errors written, read back by strict readers
  (`FuzzFacadeServeMetadata`, `FuzzGateResourceMetadata`, `FuzzWriteError`).
