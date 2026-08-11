# Architecture Contract

## 1. Project Overview

- CLIProxyAPI is a Go proxy server that exposes OpenAI/Gemini/Claude/Codex-compatible APIs.
- It is used by admins and proxy users.
- It routes inbound requests to upstream provider credentials, enforces policy, and records usage.
- New goal: add admin-only token wallet management with bundle-based top-ups, manual amount entry, append-only ledger, rollback, payment reconciliation, system-wide image safety limits, fast-mode-aware usage accounting, paged management views, and usage analytics.
- The wallet UI is admin-only and must stay readable under concurrent load, with a persistent hash route at `#/dashboard?wallet=1`.
- Success: wallet policy is enforced before upstream selection; global image generation limits protect all authenticated proxy traffic; token budget history is auditable; admin UI is responsive, mobile-friendly, and exact for token/VND conversion and fast-mode billing.

## 2. Tech Stack

- Language/runtime versions: Go 1.26+.
- Frameworks/libraries: Gin, logrus, bcrypt, existing SDK packages.
- Database/storage: file-backed state by default; existing store backends remain unchanged for upstream auth.
- Queue/cache/search: existing usage queue and runtime caches remain in place.
- Cloud/platform: local/server deployment.
- Tooling/CLI/dev server: `go build`, `go test`, `go run ./cmd/server`.
- Explicitly allowed dependencies: standard library and dependencies already in the repo.
- Explicitly banned dependencies: new third-party packages for wallet persistence, UI, or hashing.

## 3. Folder Structure

- `cmd/server/`: entrypoint and server bootstrap.
- `internal/api/`: HTTP routes, middleware, management handlers.
- `internal/managementasset/`: management panel asset sync plus the embedded default wallet panel.
- `internal/runtime/executor/`: executor and usage-reporting helpers only.
- `sdk/cliproxy/usage/`: canonical usage accounting contract.
- New wallet code belongs in a small dedicated internal package, not inside executor helpers.
- `static/`: optional local overrides for `management.html` and `wallet.html`.
- Never place wallet policy in `internal/translator/`.

## 4. System Architecture

- Main runtime components: inbound API router, access manager, auth manager, executor layer, usage publisher, management API, management panel asset.
- Communication: HTTP requests enter Gin; access middleware resolves inbound proxy keys; executors call upstream providers; usage records flow to registered usage plugins.
- Data entry/exit: client requests and management requests enter HTTP; usage leaves through plugin sinks and management JSON endpoints.
- Authoritative state: proxy-key token budget ledger is authoritative for wallet budget and policy; upstream `Auth.Quota` remains authoritative only for provider cooldown state.
- The version-controlled `internal/managementasset/wallet.html` is the canonical wallet UI. Ignored `static/wallet.html` is only a synchronized local override for development smoke tests.

## 5. Module Breakdown

- `internal/api`: request routing, auth middleware, management endpoints.
- `internal/managementasset`: updates `management.html` and owns the embedded default `wallet.html` fallback.
- `sdk/cliproxy/usage`: normalized usage contract and delivery manager.
- Wallet module: owns key-policy state, ledger, rate snapshots, token-budget conversion, service-tier billing multipliers, global image safety limits, and policy evaluation; wallet keys are server-generated only.
- Key creation is not a bare secret mint: the create request must include a positive initial token amount, which is converted through the active rate and recorded as the first ledger top-up for that key.
- Wallet module must not know upstream provider internals beyond `auth_index`, auth kind, service tier, response service tier, and usage records.

## 6. Request Flow

- Inbound AI request with wallet key: `AuthMiddleware` resolves proxy key -> wallet policy gate checks enabled/paused/debt/token budget/model allowlist -> global image gate checks image safety limits when applicable -> handler -> upstream auth selection -> executor -> usage record -> wallet settlement plugin -> token/VND conversion from the current rate snapshot and response service tier.
- Inbound image request without wallet key: `AuthMiddleware` authenticates through the existing providers -> global image gate checks image safety limits before upstream contact -> handler.
- Management request: `/v0/management/*` -> management middleware -> admin-only wallet CRUD -> ledger/rate/payment/image-limit mutation.
- Management panel: `/management.html#/dashboard?wallet=1` serves the shell route marker; authenticated `/v0/management/wallet-panel` serves a local wallet override when present, otherwise the embedded default. Both assets use management APIs for data.
- Customer usage page: Caddy rewrites `/usage` to `/account.html`; the page calls Bearer-authenticated `GET /v0/account`, which authenticates the presented wallet key via `keyPolicyManager.Authenticate` and responds purely from durable wallet aggregates, without upstream contact.
- Error path: policy block returns before upstream contact; wallet settlement failures are logged and surface in management views.
- WebSocket wallet denial path: a denied event rolls back normalized connection state before the next event; denied input never becomes incremental history.

## 7. Authentication

- Auth model: hybrid.
- Inbound proxy auth uses existing access providers.
- Management auth uses management key + localhost override.
- Wallet key identity is derived from the presented proxy key digest, not from upstream auth credentials.
- Raw wallet secrets are never stored in plaintext. Keys created or reissued after full-copy support persist authenticated AES-GCM ciphertext derived from the manager secret; admin copy decrypts it on demand. Legacy digest-only keys require explicit reissue, with a warning that the old key is invalidated.

## 8. Authorization

- Model: policy-based admin-only wallet operations.
- Roles: admin-only for wallet management in v1.
- Source of truth: management middleware plus wallet policy state.
- Enforcement points: inbound wallet policy gate and `/v0/management` middleware group.
- Privileged actions: top-up, subtract, rollback, rate change, copy/reissue, pause/resume, delete, payment status changes.

## 9. Database

- Wallet state is append-only ledger plus derived token balances and versioned rate snapshots.
- A wallet mutation must append a ledger entry; existing entries are immutable.
- Ledger balance additions are checked; overflow rejects the mutation and fails closed while loading persisted state.
- Payment reconciliation uses explicit states (`waiting_bank`, `paid`, `debt`, `rejected`) and rollback is always a compensating entry, never an in-place mutation.
- Rate changes are versioned and can be edited through either direct per-token values or VND/token bundle conversion.
- Idempotent ledger retries must match the original operation and monetary payload; conflicting reuse returns a validation error.

## 10. API Architecture

- REST API.
- Versioning follows existing `/v0/management` and `/v1` patterns.
- Wallet endpoints use concise nouns: `key-policies`, `ledger`, `payments`, `rate`, `image-limits`.
- Validation is server-side and strict for token amounts, idempotency keys, status transitions, bundle/manual rate conversion, service-tier-aware settlement, key-create initial token amounts, page bounds, and global image limit values.
- Blocked requests use policy-layer status codes before upstream selection.
- AI JSON request bodies are capped at 32 MiB both before and after supported content decoding.
- Wallet policy inspection uses the same 32 MiB raw and decoded body limit as request handlers; accepted requests are never inspected only partially.
- Responses are JSON.
- Management key creation is server-generated only; raw-key import stays rejected.
- Customer-facing endpoints: `GET /account.html` serves the embedded customer usage page (a local static override wins when mounted); `GET /v0/account` authenticates `Authorization: Bearer <wallet key>` through `keyPolicyManager.Authenticate`, returning 401 `invalid consumer key` on failure and 503 `service is disabled` when the wallet manager is absent.
- `GET /v0/account` responds only from durable truthful wallet fields: key id/name/safe preview/status/models/timestamps/effective image limits; TokenTotals budget/used/available/reserved; UsageSummary all/today requests and tokens. Unsupported metrics (performance, per-model history, recent requests, request outcomes) are omitted rather than fabricated, and the page renders them as `Không giới hạn`/`Không theo dõi`/`Chưa đo`.
- The customer dashboard is a read-only, eventual-consistent view: each aggregate (key policy, token totals, usage summary) is derived from wallet state at read time, so fields across one response may briefly disagree; ledger mutations themselves remain atomic.

## 11. Business Flow

- Top-up: admin selects a preset bundle or enters a manual amount, records a `waiting_bank` payment, then settles it as `paid` or `debt`.
- Create key: admin supplies a positive initial token amount, the key is minted server-side, and the initial token grant is written as the first ledger top-up so the key starts funded.
- Spend: inbound request reserves estimated tokens, upstream executes, actual usage settles, and the ledger appends the true charge.
- Pricing: the current rate is editable as a conversion pair, with the wallet able to derive token/VND cost from that snapshot and apply the current fast-mode multiplier when the request/service tier requires it.
- Positive billable usage rounds up to at least one credit. Reservations snapshot the active rate version and per-token value; settlement uses that snapshot with the response service-tier multiplier.

## 12. Dependency Graph

- API -> wallet policy -> usage contract -> executors/management.
- Wallet policy may depend on `sdk/cliproxy/usage` but not on provider-specific translators.
- Management UI depends on management APIs only.
- Cycles between wallet state and upstream auth selection are forbidden.

## 13. External Services

- Existing upstream providers remain unchanged.
- Management panel asset may be downloaded from GitHub if a local override is absent.
- Wallet logic returns raw secrets only in authenticated admin create, reissue, and copy responses; it never sends them to an upstream or other external service.
- No new network dependency is required for wallet core.

## 14. Configuration

- Environment variables: existing management, auth, and writable-path envs remain.
- Local vs production: local static `static/management.html` may override the remote panel asset when present.
- Secret handling: wallet key digests use keyed HMAC/KDF with a server secret; retrievable key ciphertext uses AES-GCM with a distinct derived key and is never serialized by safe management views.
- Missing-config behavior: safe defaults; wallet features stay disabled or read-only if state is absent.
- UI configuration for top-ups must preserve preset amount chips plus a manual entry field; never hard-code a single bundle size.

## 15. Logging

- Log destinations: existing logrus output and request logs.
- Required fields: request ID, key ID preview, action, status, idempotency key.
- Never log raw proxy keys, raw wallet secrets, or payment proofs.
- Correlate wallet actions with existing request IDs where possible.

## 16. Error Handling

- User-facing errors are JSON and specific.
- Retryable actions use idempotency keys and locked state transitions.
- Non-retryable invalid states return clear 4xx responses.
- Ledger corruption must fail closed for wallet reads.

## 17. Security

- CORS stays existing.
- Rate limiting includes global image generation safety limits before upstream selection; per-key wallet RPM/image limits are not part of the user-facing wallet contract.
- Explicit Responses image generation, including non-wallet HTTP and WebSocket traffic, passes the global image gate; dedicated wallet image routes also reserve any declared token budget. Failed anonymous WebSocket events refund the durable daily image reservation while the per-minute window remains attempt-based.
- Raw-key import is unsupported: wallet key creation is server-generated only, and management requests carrying a raw `key` field are rejected with HTTP 400.
- Input validation rejects invalid amounts, invalid status transitions, missing idempotency keys, unauthorized access, invalid page sizes, invalid image limits, and invalid service-tier billing inputs.
- Key patch validation is atomic. A resolved pending payment is corrected by rolling back its resolution entry, not by rolling back the zero-impact pending entry.
- No plaintext raw-key storage, no raw-key logging, and no duplicate-hash copy semantics. Ciphertext or decrypt failures fail closed.
- The customer account endpoint serializes only an explicit durable-field allowlist; raw key, digest, ciphertext, owner, notes, actor, auth index, upstream credentials, and management data are never exposed.
- Threat assumption: possession of management credentials authorizes copying current wallet keys. At-rest ciphertext protects a wallet-state snapshot only when the separate manager secret is not also compromised; it does not protect against a compromised admin session or running process.

## 18. Performance

- Keep wallet checks synchronous and cheap.
- Ledger reads may use derived counters for speed.
- Request path must avoid extra upstream round trips.
- Usage settlement remains post-request and idempotent.
- Image usage accounting bills only successful image outputs. Streaming per-image completions accumulate independently from output snapshots; the final billed count is the larger source, so terminal snapshots never double-count completion events.
- Usage summaries should support bounded windows such as 1d, 3d, 7d, and 30d without full-history rescans per key on every interaction.
- List, ledger, and payment management APIs must cap page sizes so the browser never renders unbounded wallet state.

## 19. Scalability

- Start with single-node file-backed state.
- Ledger writer is single-process serialized.
- Derived counters may be cached in memory.
- Future storage backends can be added later, but not required for v1.

## 20. Deployment

- Environments: local dev, test, production.
- Build artifact: existing Go server binary.
- Management panel: `management.html` may be synced at runtime; `internal/managementasset/wallet.html` is the version-controlled embedded default. Production binds only the management shell override so image deployments update wallet UI without relying on ignored `static/wallet.html`.
- Customer usage page: the production page is embedded in the server binary (`internal/managementasset/account.page`), preserved with only unsupported-metric states adjusted for truthfulness (untracked values render as `Không giới hạn`/`Không theo dõi`/`Chưa đo`), and served at `/account.html`; Caddy rewrites `/usage` to it. Production does not bind a stale `account.html`; a local `account.html` override remains available for development.
- Rollout: `dev` receives development pushes and runs CI without deploying; only a CI-green `dev` to `main` promotion can trigger production deployment.
- Rollback: production keeps the previous `CPA_IMAGE`; a failed Compose/image-identity/local-health gate atomically restores the previous env and recreates the prior service without deleting data or volumes. With no prior image, the failed first-deploy service is stopped.
- CI gate: every pull request and every push to `dev` or `main` runs the Go formatting check, `go test ./...`, the server build, and a non-pushing Docker image build; the required job id remains `build` for branch-protection compatibility.
- CD gate: a push to `main` reruns CI, builds an immutable `cpa-fork:git-<commit>` Docker image, streams it over a restricted deploy-only SSH identity, runs `docker compose up -d`, verifies the running container image ID matches the streamed image, then verifies local plus public health. Production credentials stay in GitHub Secrets.
- Main-branch protection requires a pull request and the CI `build` check, blocks force pushes and deletion, and applies to administrators. `dev` remains directly pushable so it can serve as the integration branch.

## 21. Testing

- Unit tests cover key digesting, encrypted full-key copy across reload, legacy copy requiring reissue, server-generated key creation with raw-key rejection, required initial token grants, token bundle conversion, ledger append/rollback, payment state transitions, fast-mode billing selection, global image safety limits, and rate conversion.
- Customer usage page tests cover page serving (embedded and local override), missing/invalid bearer auth, valid key quota mapping, disabled wallet, and absence of sensitive fields in the account response.
- Integration tests cover inbound blocking, settlement dedupe, concurrent admin mutations, paged management endpoints, admin-only access, management endpoints, and the guarded key-copy response contract.
- UI tests cover responsive token-budget wallet list/detail/modal behavior, persistent wallet hash route, full-key copy with explicit legacy reissue warning, top-up presets/manual amount, create-key initial token input, rate editing, image-limit settings, payment status, rollback, pause/resume, delete, and mobile summary.
- CI verification is the authoritative repeatable gate for formatting, full Go tests, server compilation, and Dockerfile validity; browser/UAT checks remain release/staging evidence rather than PR secrets-dependent jobs.

## 22. Coding Convention

- Follow `gofmt` and existing repo style.
- Keep comments in English.
- Do not add broad abstractions for one use case.
- Use structured logging and avoid secrets.
- Keep new code small and focused.

## 23. Design Pattern

- Patterns intentionally used: append-only ledger, policy gate before upstream selection, usage-plugin settlement, static management panel override.
- Patterns intentionally banned: mutable wallet counters as source of truth, plaintext raw-secret persistence, duplicate-digest-as-copy behavior, and live-rate repricing of historical rows.
- Seam: inbound middleware and usage plugin.
- Dependency injection: existing manager/middleware wiring.
- Repository/factory/service rules: no one-off factories for wallet types.

## 24. Strengths

- Existing usage normalization already supports precise post-settle accounting.
- Existing management middleware already gates privileged routes.
- Existing management panel asset mechanism already supports a local static override.
- Callers rely on current upstream auth/cooldown behavior.

## 25. Technical Debt

- Image settlement now carries successful image counts where OpenAI/Codex payloads expose them; providers without explicit image results remain coarse.
- XAI image/video usage is still coarse.
- Remote management panel sync can overwrite local assets unless the override is explicit.
- The file-backed wallet state rewrites on each mutation; a journaled store is deferred until measured settle bursts require it.

## 26. Improvement Proposal

- Add wallet state as a dedicated policy module.
- Add explicit image counts and tier markers to usage records where providers expose them.
- Version exchange rates and bundle prices.
- Keep server-side pagination and capped page sizes for all wallet management lists.
- Gradually move wallet state to a richer store only if single-node file-backed state becomes limiting.

## 27. Appendix

- Glossary: proxy key, provider credential, wallet, ledger, reservation, settlement, rollback.
- Notes: local `static/management.html` should carry a marker comment so the asset updater preserves it.
