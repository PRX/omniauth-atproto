# omniauth-atproto: full atproto OAuth client profile

## Status

Phase 1 is implemented in this branch. The remaining phases are planned, not started.

## Purpose

Make the strategy a complete atproto OAuth **client**, so an application can opt into
every client-side capability in the atproto OAuth profile, while keeping today's
confidential web/handle flow as the default.

This is not a plan to implement the whole OAuth standard or to become a PDS. The
strategy stays a client: it does not serve authorization-server metadata, issue
nonces, render an authorization UI, or enforce atproto permissions.

## Baseline

Built on top of:

- `fix/oauth-hardening` (PR #16): SSRF guard, per-login DPoP key, DID/issuer binding,
  scope and DPoP token checks, key permissions, PDS/issuer info.
- `feat/dpop-nonce-metadata` (PR #17): DPoP nonce reuse, metadata generator
  validation, simplecov pin, documented limitations.

## Decisions

| Topic | Decision |
|---|---|
| `omniauth-oauth2` floor | Keep `~> 1.8`; do not require 1.10. Accept and document single-in-flight sign-ins on 1.8; CI covers 1.8 and latest. |
| Public clients | Implement, opt-in. |
| Native/loopback dev | Implement, opt-in, dev-only. Expose `plc_directory`; no custom DNS resolver. |
| Refresh tokens | Leave to `atproto_client`; do not add a refresh helper now. |
| `jwks_uri` | Implement as an alternative to inline `jwks`; keep `client_jwk` for the `kid`/assertion unless that proves impossible. |
| Expired token | Fail cleanly before the dependency can attempt a refresh without DPoP/client assertion. |
| HTTP body cap | Do not implement now. Document the residual risk; it belongs upstream in `ssrf_filter`. |

## Client capability matrix

| Spec area | Client obligation / option | Status after this plan | Spec / reference support |
|---|---|---|---|
| Client ID & metadata | https client ID, required fields | Generator validates; strategy validates at boot | Spec required; reference client validates metadata |
| Client type | `private_key_jwt` or `none` | Confidential default; public opt-in | Spec defines both; AS must support both; reference client negotiates both |
| Localhost dev | Virtual `http://localhost` client ID, native, public | Opt-in native/loopback mode | Spec: AS support encouraged but optional; reference client has loopback builders |
| Account start | Handle or DID, bidirectional handle check | Done | Spec allowed; reference resolver accepts handle/DID |
| Server start | PDS/entryway URL, mandatory post-token verification | Implement | Spec allowed, post-token check mandatory; reference `OAuthResolver.resolveFromService` + `verifyIssuer` |
| Scopes | `atproto` required; minimal auth-only scope | Done (`atproto`) | Spec required; reference defaults to `atproto` |
| Authorization request | PAR, PKCE S256, state, redirect, scope, assertion, `login_hint` | Done; omit `login_hint` for server start | Spec required; reference client |
| Token response | `sub` DID, `scope` contains `atproto`, `token_type: DPoP` | Done | Spec/atproto token schema |
| Tokens | DPoP-bound; refresh; revoke | DPoP done; refresh delegated; revocation added | Revocation endpoint in reference provider; reference client revokes on verification failure |
| DPoP | Per-session key, nonce, `jti`, `htm`/`htu`, `ath` | Done via `atproto_client` + nonce reuse | Spec required; RFC 9449 |
| AS metadata | Verify required fields | Expand to full required set | Spec required; reference resolver validates |
| Resource metadata | Single AS; `protected_resources` match | Single AS done; add `protected_resources` | RFC 9728 §4; reference resolver checks |
| Security | SSRF, hardened HTTP | SSRF + timeouts done; body cap documented | Spec recommends hardened clients |

## Phases

### Phase 1 — 1.8 harness, extraction, expired-token guard

No new login capability.

- Add `gemfiles/omniauth_oauth2_1_8.gemfile` and a CI job that runs the specs against
  `omniauth-oauth2 ~> 1.8.0`.
- Skip the parallel-sign-in spec below 1.10, since the dependency stores one state and
  one PKCE verifier there. Document the limitation.
- Extract behavior-preserving modules:
  - `OmniAuth::Atproto::Discovery` — PDS/issuer metadata fetch and validation helpers.
  - `OmniAuth::Atproto::Session` — per-state `authorization_info` storage.
  - `OmniAuth::Atproto::ClientAuth` — client assertion construction.
- Fail with `token_expired` when the token response is already expired, before any
  dependency refresh path can run.
- Add a plan doc for review.

### Phase 2 — Full metadata validation + revocation

- Validate the AS metadata fields a client relies on: response types, grant types,
  PKCE `S256`, the configured client auth method, `ES256` signing for confidential
  clients, `atproto` scope, `iss` parameter support, PAR requirement, DPoP `ES256`,
  client metadata document support.
- Check `protected_resources` includes the PDS resource when advertised (RFC 9728 §4).
- Capture `revocation_endpoint` and add `revoke_token`.
- Revoke after `did_mismatch`, `invalid_token_type`, `invalid_scope`, and service-start
  issuer mismatch; ignore revocation errors.

### Phase 3 — Public clients

- `client_auth_method: :private_key_jwt` (default) or `:none`.
- Public mode requires no key material, omits the client assertion and JWKS, and sets
  `token_endpoint_auth_method: none` in metadata.
- DPoP remains mandatory.
- Document the shorter session/refresh lifetimes ASes may apply to untrusted clients.

### Phase 4 — Server start (PDS/entryway)

- Accept a `server` input and an `https://` value in the handle field.
- PDS-first discovery with issuer fallback, mirroring the reference resolver.
- No `login_hint` in this path.
- After the token, re-resolve `sub` → DID document → PDS → resource metadata → AS
  issuer and compare to the issuer bound to the session. This post-token check is
  mandatory for server start.
- Fail before building the auth hash and revoke the token on mismatch.

### Phase 5 — Native/loopback development

- Options: `application_type: :web | :native`, `allow_http_localhost: false`,
  `plc_directory:`.
- Build the virtual `http://localhost` client ID with `scope`/`redirect_uri` query
  parameters; it is a public, native client.
- Allow only exact `localhost`/`127.0.0.1`/`[::1]` over http when explicitly enabled,
  and only for OAuth endpoints. All other private/loopback targets stay blocked.
- Development only; document the setup.

### Phase 6 — `jwks_uri` and metadata completeness

- `MetadataGenerator` accepts exactly one of inline `client_jwk` or `jwks_uri` for
  confidential clients; neither for public clients.
- Validate `jwks_uri` as https with no userinfo/fragment.
- Keep `client_jwk` as the source of the assertion `kid`.
- Add optional `logo_uri`, `tos_uri`, `policy_uri`; validate https.
- Document dual-key rotation: keep the old key published until its sessions end.

### Phase 7 — Documentation and release

- README capability matrix and configuration examples.
- Security note: 5s timeouts and SSRF checks today; response bodies are still
  buffered, which is an upstream `ssrf_filter` gap. Do not implement a local body cap.
- Version bump 0.1.5 → 0.2.0.

## PR sequence

| PR | Contents |
|---|---|
| A | Phase 1 |
| B | Phase 2 |
| C | Phase 3 |
| D | Phase 4 |
| E | Phase 5 |
| F | Phase 6 |
| G | Phase 7 |

Each PR is stacked on the previous one.

## Acceptance criteria

- Default initializer behavior is unchanged.
- Specs cover: web confidential, web public, server start confidential, server start
  public, loopback public, `jwks_uri`, revocation present/absent.
- CI runs on Ruby 3.3/3.4/4.0 with the current `omniauth-oauth2`, plus a 1.8 leg.
- Only the parallel-sign-in spec is skipped on 1.8.
- SSRF tests still pass; loopback allowance is exact and opt-in.
- No non-DPoP refresh path is reachable.

## Out of scope

- Being a PDS or authorization server.
- Serving authorization-server metadata, issuing nonces, or rendering an auth UI.
- atproto permission enforcement.
- JAR/JARM.
- A refresh-token helper in this gem.
- A local HTTP response-size cap; track upstream `ssrf_filter`.
