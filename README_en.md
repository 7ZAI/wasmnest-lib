# wasmnest-lib

**The WasmNest capability repo (application-agnostic engines)**: of the four repositories (platform / capability / applications / testing), this is the only one dedicated to **reusable mechanisms + port abstractions + contracts**. It never reads platform or application source and makes no product decisions; it only provides plugin mechanisms and capability-domain engines that any host (desktop / mobile / headless) can depend on directly.

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-stable-DEA584?logo=rust&logoColor=white)](https://www.rust-lang.org)
[![WebAssembly](https://img.shields.io/badge/WebAssembly-Component-654FF0?logo=webassembly&logoColor=white)](https://component-model.bytecodealliance.org)
[![Status](https://img.shields.io/badge/status-alpha-orange)](#9-project-status)

English | [简体中文](README.md)

> This README is a **navigation-oriented introduction**, not a development specification. Hard constraints, boundary locks and task routing are defined by [AGENTS.md](./AGENTS.md) and each crate's source of truth (`Cargo.toml` description, `src/lib.rs` header comments, WIT). When prose conflicts with reality, the source of truth and executable locks win.

## 1. Project Shape

- **No root workspace**: 22 independent crates (each with its own `Cargo.toml` and tracked `Cargo.lock`) plus 4 fixture crates. All commands run inside a crate directory; there is no repository-level `cargo test`.
- **Version line**: every crate restarts at `0.0.1`; the contract version `wasmnest:plugin@0.1.0` has a single handwritten source of truth in `wasmnest-contract` (which is also the **zero-dependency shared vocabulary** crate: package name / version + cross-layer guard constants).
- **WIT is split per package**: `wasmnest:plugin@0.1.0` (core imports + guest exports) plus independently versioned domain packages (`wasmnest:{mdns,pty,audio,stt,peer,tunnel,http,ws,notify,clipboard,browser}@0.0.1`). Bump only the package you change; the platform `release-manifest.json` pins each package in `contract.packages`.
- **Consumption**: the platform's two hosts and the test repo depend on this working tree directly through sibling paths (no copies, no registry publication). The library depends on **no end-side SDK** either — the former reverse version dependency on `wasmnest-plugin-api` was removed together with the static Rust plugin surface.

## 2. Dependency Layering

Capability crates default to **pure engine mechanisms + port abstractions** (zero WIT / zero SDK / zero wasmtime / **zero host frameworks (Tauri, actix) / zero bundled SQLite / zero system-info collection and file watching**), so any host can depend on them. Only the `common-host` feature adds the WIT binding layer. The criterion is executable: `sh scripts/check-default-form-deps.sh` (the same command CI runs).

> **Boundary note**: `wasmnest-server-http` / `-websocket` and the `transport` feature of `wasmnest-base` are **not** covered by that promise (their default shape contains actix); `wasmnest-server-link-crypto` pulls rusqlite (link-encryption policy persistence). The transports are now decoupled: http and websocket do not depend on each other or on any composition layer; they depend downward only on `wasmnest-base` (with the `transport` contract) and the link-encryption domain, and each listens on its own port. `server-peer-net` remains an independent engine domain with zero transport dependencies. `wasmnest-wasm-core` **is** covered: its production tree has **zero concrete providers** — Tauri / actix / rusqlite / reqwest / notify / zip / `server-{http,websocket,peer-net}` are all gone, with SQLite, archive extraction and peer context assembled explicitly by the host. Only `windows-sys` remains, on the Windows target, for `app_cli`'s cross-platform CLI PATH primitive (audited by `provider_boundary_lock`). The four-form dependency gate (`scripts/check-wasm-core-host-deps.sh`) holds an empty ratchet.

Dependencies point downward; horizontal edges are pinned by each crate's `dependency_direction_lock.rs` / `boundary_lock.rs`:

```text
apps (wasm-apps / third party)
   │  WIT host-* · bus · events · inter-app calls
   ▼
capability-domain crates (default = pure engine + ports; common-host adds WIT bindings)
   ▼
wasmnest-host-kit (assembly time: state / module contracts / registry)
   ▼
wasmnest-wasm-core (runtime: runtime shell + core bindings + host_api adapters)
   ▼
desktop / mobile host src-tauri/src/ (composition root · thin shell) — platform repo
```

## 3. Crates at a Glance

| Directory (package) | Positioning (one line) | Shape / features | WIT source | Main consumers |
| --- | --- | --- | --- | --- |
| `wasmnest-contract` | **Contract source of truth (zero dependencies)**: single handwritten source of `PACKAGE` / `PACKAGE_NAME` / `PACKAGE_VERSION` + cross-layer guard constants (`PLUGIN_DB_*` / `DEFAULT_ERROR_CODE`) + WIT shards for OS capabilities with no Rust implementation (clipboard / notify) | no features | `wit/{clipboard,notify}.wit` | wasm-core (derives after `use`), wasmnest-base / host-api-core / cli-engine (constant re-exports), both hosts' `compose.json`, platform scripts and locks (read the source with regexes) |
| `wasmnest-wasm-core` | Complete plugin mechanism: wasmtime component host runtime shell + host_api adapters + security gates + main library / engine face | `default = ["desktop-assembly"]`; `test-support` | `wit/core.wit` + `wit/worker.wit` (self-contained worker world shard, shared by both ends) | platform hosts (desktop on by default / mobile with `default-features = false`), test repo |
| `wasmnest-host-kit` | Assembly-time mechanism core: `WasmPluginState` / `HostModule` contracts / automatic registry / limits / metrics | no features | — | both hosts, every `common-host` domain, wasm-core |
| `wasmnest-host-api-core` | host_api **implementation layer** for WIT-free domains: gate / storage / bus / database / log / events / fs | no features | — | wasm-core adapters |
| `wasmnest-plugin-archive` | **Single shared implementation** for reading/extracting plugin packages: zip path traversal / symlink / entry & size limits / corrupt-package rejection + explicit errors; the core consumes it only through the `host-api-core::plugin_archive` narrow port | no features | — | desktop host, mobile host |
| `wasmnest-base` | server **leaf foundation**: error envelope / constants / system-info DTO / network config shapes / connection identity / port traits / wire. Default dependency tree depends only on the zero-dependency contract crate | `default = []`; `tauri-compat` / `mdns` / `system-info` optional and off by default | — | almost the whole repo + both hosts + test repo |
| `wasmnest-server-link-crypto` | Link-encryption host domain: app policy / static X25519 identity / HKDF direction derivation / filter execution; the byte protocol lives in `wasmnest-link-crypto` | no features | — | http / websocket (direct), both hosts |
| `wasmnest-server-http` | HTTP transport + `host-http` binding layer (endpoint registry / gateway / middleware / DTO anchors) | `default = []`; `common-host` | `wit/http.wit` | desktop host (common-host), wasm-core (engine face), mobile host (engine face), test repo |
| `wasmnest-server-browser` | Browser-rendering capability domain + `host-browser` binding layer (navigation / declarative CSS extraction / protocol and private-network gates / response limits); the browser process is injected by an end backend through `BrowserPorts` | `[]+ch` | `wit/browser.wit` | desktop host (common-host + real backend), mobile host (engine face + stub) |
| `wasmnest-server-websocket` | WebSocket transport + `host-websocket` client-domain wiring / server-side engine functions | same as above | `wit/ws.wit` (shared with ws-client-engine) | same as http |
| `wasmnest-server-peer-net` | Peer-to-peer **engine domain** (incl. base mechanisms in `base/`: identity/libp2p transport/trust/mDNS registration/transfer-session primitives — absorbed from the former `wasmnest-peer-net`) + `host-peer` binding layer (not a transport; does not join the actix composition) | same as above | `wit/{peer,tunnel}.wit` | desktop (common-host), mobile (engine face), test repo |
| `wasmnest-p2p-engine` | **libp2p mechanism engine**: node identity bridge (node_id ↔ PeerId) / swarm lifecycle / inbound admission gate / named-stream protocols and link registry (peer-net's transport stack since P1) | `default = []`; optional `relay` | — | `wasmnest-server-peer-net`, test repo |
| `wasmnest-discovery-engine` | mDNS capability domain: shared daemon + type hub + browse/advertise handle tables + host advertiser face | same as above | `wit/mdns.wit` | desktop (common-host), mobile (engine face), test repo |
| `wasmnest-pty-engine` | PTY capability domain + cross-platform pseudo-terminal engine (process lifecycle / reader thread / ring buffer) | same as above | `wit/pty.wit` | desktop host (common-host) |
| `wasmnest-audio-engine` | Audio capture capability domain + PCM capture engine (device enumeration / session lifecycle / normalization to interleaved S16LE / cursor-based ring fetch / level metering); `backend-cpal` adds the cpal backend for four platforms (off by default) | `[]+ch`; `backend-cpal`; `test-util` | `wit/audio.wit` | desktop (common-host), mobile (engine face) |
| `wasmnest-stt-engine` | Local speech-recognition capability domain + recognition engine (fixed catalog / PCM sessions / async jobs / model download and import); `backend-whisper` adds the whisper.cpp backend and `model-download` adds HTTP download (both off by default) | `[]+ch`; `backend-whisper`; `model-download`; `test-util` | `wit/stt.wit` | desktop (common-host) |
| `wasmnest-ws-client-engine` | WS **outbound client** domain: handle table / two tasks / heartbeat / backoff reconnect / reclaim on disable | no features | `wit/ws.wit` (shared contract source) | mobile host, test repo |
| `wasmnest-cli-engine` | CLI mechanism skeleton: built-in command catalog (vocabulary source) / argv parsing / help and completion / local IPC wire frames; zero internal crate dependencies | no features | — (no guest face for CLI) | platform CLI / headless bin (not implemented yet) |
| `wasmnest-crypto-engine` | Neutral cryptographic primitives (aes_gcm/chacha/hybrid/kdf/rsa/x25519) + name-addressed registry + its own `CryptoError`; zero internal crate dependencies | no features | — (WIT face lives in host `plugin/crypto.rs`) | desktop host, server-link-crypto |
| `wasmnest-link-crypto` | Link-message encryption protocol core: HTTP envelope / WS handshake IKM / binary frames | no features | — | `wasmnest-server-link-crypto` (host-side policy and execution), both hosts |
| `wasmnest-relay` | **WAN-traversal relay daemon**: libp2p Circuit Relay v2 server + quotas / metrics / enrollment tokens + `init`/`run`/`doctor`/`print-addrs`; standalone Linux binary + Docker + Compose (`deploy/relay/`), zero internal crate dependencies | no features | — | public relay deployments only (**never enters host dependency lists**) |

## 4. Group Details

### 4.1 Contracts and the Plugin-Mechanism Trio

- **`wasmnest-contract`**: **zero-dependency shared vocabulary** — single handwritten source of the contract package name / version plus cross-layer guard constants (`PLUGIN_DB_*` / `DEFAULT_ERROR_CODE`); `[dependencies]` must stay empty (enforced by a standing test). Hosts consume the package name / version only through wasm-core's re-export; in-repo zero-dependency vocabulary crates may depend on it directly. `PACKAGE_NAME` / `PACKAGE_VERSION` / `PACKAGE` must keep the exact shape `pub const <NAME>: &str = "<value>";` (including `: &str`, no macro, no `env!` / `concat!`) — two Node parsers in the platform repo read this shape, making it a cross-language textual contract.
- **`wasmnest-host-kit` (assembly time)**: mechanisms only — instance state (including WASI slots, always compiled), `HostModule` contracts, automatic registry (collect → order → allowlist → linker assembly), lifecycle hooks, port assembly self-report, routing vocabulary, limits / metrics. No product nouns are allowed in this crate.
- **`wasmnest-host-api-core` (runtime implementation layer)**: mechanism semantics for host_api domains that do not depend on WIT bindgen traits or end-specific types. Each domain has two layers: implementation (this crate) plus per-end adapters (in wasm-core or the host). `config` / `http` have been judged **not to extract**; do not unify them casually.
- **`wasmnest-wasm-core` (runtime whole core, single shape)**: the plugin-system microkernel — `manager/` (loading / lifecycle / instance calls / tasks / hot reload), `manager/runtime/` (unified runtime shell + the **only legal core binding** `core_binding.rs`), `host_api/` (adapters), `security/`, `system/` (persistence via narrow host-injected repositories). There is no common/bare split: end differences are injected through `HostModule` self-report, `GuestEventDispatcher`, `AbiPolicy` / `HostFactsPort`. `desktop-assembly` (on by default) is the desktop-only assembly surface; the mobile host disables it with `default-features = false`. `test-support` is the test surface.

### 4.2 Capability-domain Engines (eight crates with `common-host`)

Default shape = **pure engine mechanisms + port abstractions**, with zero WIT / SDK / wasmtime / host frameworks. `common-host` adds `bindgen!` / `HostModule` self-report / `inventory::submit!` / `impl Host`. Enabling the feature changes no ABI, WIT, permission bits, event shapes or registration. Platform differences are injected through port traits (permission gate / event delivery / background tasks / paths / system info, etc.); **missing ports fail visibly**.

- **`wasmnest-server-http`**: HTTP transport + `host-http` binding layer (2 inbound + 2 outbound primitives: `fetch` / `request-egress-consent`).
- **`wasmnest-server-browser`**: Browser-rendering capability domain (`host-browser`, 1 primitive). Mechanisms only — protocol allowlist / private-network ruling / selector-shape validation / extraction-script generation and output parsing / response limits / stable error codes. The browser process (sidecar / CDP) and the mobile stub are injected by an end backend through `BrowserPorts`; this crate carries no browser or CDP dependency.
- **`wasmnest-server-websocket`**: WebSocket transport (connection skeleton / plugin endpoint channels / registry / graceful shutdown) + `host-websocket` binding layer.
- **`wasmnest-server-peer-net`**: the peer-to-peer **engine domain**, not a transport — it does not join the actix composition, filter chain or link encryption. mDNS handles are injected as plain values through `MdnsPort` (single-listener invariant). Product business (transfer tasks / policies / history / shared roots / browsing orchestration) lives in apps-repo plugins; this crate keeps only engine primitives and lifecycle, plus the base mechanisms (absorbed from `wasmnest-peer-net` into `base/`: identity/trust/mDNS registration/transfer-session primitives) as its own content, with the transport stack provided by `wasmnest-p2p-engine` (noise/yamux named streams).
- **`wasmnest-discovery-engine`**: mDNS capability domain. The process-wide shared daemon may only be created once, in `engine.rs`; for a given service type only `type_hub.rs` may call `daemon.browse` / `stop_browse` (a duplicate browse silently kills other event streams).
- **`wasmnest-pty-engine`**: PTY capability domain (`host-pty` 6 primitives) plus the plugin-private pseudo-terminal engine face. The engine face is cross-platform and wasm-free; it accepts only caller-computed argv and does no shell wrapping; output goes through a ring buffer with watermark notifications.
- **`wasmnest-audio-engine`**: Audio capture capability domain (`host-audio` 8 primitives) plus the PCM capture engine face — device enumeration / capture session lifecycle / normalization (target sample rate + channels to interleaved S16LE) / bounded ring fetch by cursor / level metering. Capture callbacks never block and the data plane is pull-only (no push callbacks); VAD / segmentation / encoding / ASR orchestration belong to the app repo. The cpal backend only enters the graph through the `backend-cpal` feature (the default form has zero native audio dependencies), and a host may supply its own `CaptureBackend`.
- **`wasmnest-stt-engine`**: Local speech-recognition capability domain (`host-stt` 14 primitives) plus the recognition engine face — fixed catalog (base / small / turbo, SHA-256 verified, mirror prefix configurable) / PCM sessions (16 kHz mono S16LE) / async jobs / model download and import. Models are host-shared assets; plugins only hold model ids. The whisper.cpp backend enters only through `backend-whisper` and HTTP download only through `model-download` (both off by default, so the default form has zero native inference / network dependencies), and a host may supply its own `SttBackend`.

### 4.3 Server Layering (`base` / `core` / transports)

- **`wasmnest-base`** is the leaf foundation: its default dependency tree depends only on the zero-dependency contract crate (no tauri / rusqlite / notify / wasmnest-link-crypto / mdns-sd / sysinfo). The three features `tauri-compat` / `mdns` / `system-info` are **off by default** and must be enabled explicitly by consumers (the desktop host enables all three; `server-peer-net` enables `mdns`); when off, boundaries use explicit `map_err` (orphan rule). Changing its dependency surface affects the whole repo (including the headless host).
- **`wasmnest-server-link-crypto`** is the link-encryption host domain: policy / identity / session keys / filter execution; http and websocket depend on it directly and still have zero horizontal imports between them.
- The `transport` feature of `wasmnest-base` carries both the face contract and the bootstrap: `TransportFace`, `transport::serve_face` (one face = one Actix instance on its own port) and `serve_peer_face_on` (loopback multi-face entry for the tunnel). **HTTP and WebSocket listen on independent ports**; either face failing to start fails the whole start.
- Capability domains in default shape must not pull actix; the transports and the `transport` feature of `wasmnest-base` are the exceptions; `server-link-crypto` is an exception that pulls rusqlite (policy persistence). `wasm-core` **has no exception any more**: its production tree has zero concrete providers and the four-form dependency gate holds an empty ratchet (the only remaining entry is `windows-sys` for `app_cli`, on the Windows target).

### 4.4 Foundations, Independent Domains and the Contract Room

- **Peer-to-peer base mechanisms** (absorbed from the former `wasmnest-peer-net` crate into `wasmnest-server-peer-net`'s `base/`): reinstalling means a new identity (deliberately separate from device identity); libp2p noise identity public key = node public key, fingerprint = identity (`node_id = hex(SHA-256(raw ed25519 key))`, PeerId cross-verified through `identity_bridge`); untrusted inbound connections stop at an application-layer confirmation gate; `_wasmnest-peer._tcp.local.` is completely independent of the legacy terminal link service `_wasmnest._tcp`.
- **`wasmnest-p2p-engine`**: libp2p mechanism engine (peer-net's transport stack since P1) — how connections are built, streams opened, identities verified and the admission gate enforced; trust lists, wire semantics and the `host-peer` WIT domain stay in peer-net. Zero internal crate dependencies; optional `relay` feature (Circuit Relay v2 client).
- **`wasmnest-link-crypto`**: link-message encryption protocol core, pure byte protocol only. Constants and algorithms are a compatibility surface and must match the mobile TypeScript implementation byte for byte — changing a constant is a cross-end breaking change.
- **`wasmnest-ws-client-engine`**: WS outbound client domain (`host-websocket` client subset, 5 primitives + reclaim on disable). Platform differences (permission gate / delivery / background tasks / jwt issuance / backoff) are injected through `WsClientPorts`; the production dependency list contains zero internal crates.
- **`wasmnest-crypto-engine`**: exposes only neutral algorithm primitives with no business semantics; no authentication orchestration, negotiation or key policy; key material is always supplied by the caller, and host identity keys are never touched. It carries its own `CryptoError` (`Display` returns the legacy message verbatim) with zero internal crate dependencies — mapping back to envelope errors is the consumer's explicit boundary responsibility.
- **OS capability WIT shards** (clipboard / notify): WIT only, zero Rust implementation, living in `wasmnest-contract/wit/`; both domains remain independent WIT packages (each bumping on its own). Unsupported platform capabilities (such as no vibration on desktop) are documented as silently ignored; implementations must not turn that into an error.
- **`wasmnest-cli-engine`**: CLI mechanism skeleton (command catalog / argv parsing / help and completion / local IPC wire frames) with zero internal crate dependencies; `WireError` is a pure wire type, and host-error → semantic-code mapping lives in the host.

### 4.5 Default-shape gate (no crate)

- **`scripts/check-default-form-deps.sh`** is the single executable criterion for the default shape — no dedicated probe crate: it compares `cargo tree -e normal` by exact package-name tokens. Host-agnostic crates may not show `tauri` / `actix*` / `rusqlite` / `sysinfo` / `notify` / `inotify`; the eight `common-host` capability domains additionally may not show `wasmtime` / `wit-bindgen` / `inventory` / `wasmnest-host-kit` / `wasmnest-plugin-api` (re-introducing the desktop binding surface into a default tree turns the gate red).

## 5. Fixture Crates (not in the list above, not published)

- `wasmnest-host-kit/fixtures/forced-link-probe`: forced-link proof — link-time attributes cannot be both "present" and "absent" in one process, so it maps to two independent test binaries (`forced_link` / `forced_link_absent`).
- `wasmnest-wasm-core/fixtures/{wasi-test,wasip3-test,p3-async-host-import-test}`: self-contained WASI / WASI p3 / async host-import fixtures bound to this crate's `wit/` (core.wit contract source; the wasip3 fixture loads the directory), with zero SDK dependencies.
- `wasmnest-wasm-core/fixtures/{worker-main,worker-guest,worker-host-import}`: worker scheduler fixtures (host-plugin side / the worker under test / a violating host-import counterexample), built for `wasm32-wasip3` (pinned nightly + `wasm32-wasip3` target) against `wit/worker.wit` and `wit/core.wit`.

## 6. Four-repo Collaboration

This repo is the **mechanism source of truth** for the four repositories: the platform's two hosts consume it directly through Cargo sibling paths, the test repo reads the same physical path (so the dependency graph contains exactly one copy and type identity holds), and apps use capabilities only through the platform SDKs.

```text
wasmnest/        platform: dual-end hosts + per-end SDKs + build / release tooling
wasmnest-lib/    capability (this repo): application-agnostic engines + ports + WIT sources
wasmnest-apps/   applications: all business wasm apps
wasmnest-test/   testing: real cross-end interop + cross-repo contract locks
```

| Repository | Relationship to this repo |
| --- | --- |
| [wasmnest](https://github.com/7ZAI/wasmnest) | Depends directly via `../../../wasmnest-lib/<crate>`; versions pinned by `repos.lib.tag` in the platform's `release-manifest.json` |
| [wasmnest-lib](https://github.com/7ZAI/wasmnest-lib) (this repo) | Never reads platform / app source; single source of truth for contracts and mechanisms |
| [wasmnest-apps](https://github.com/7ZAI/wasmnest-apps) | Never depends on this repo directly; apps use platform SDKs, and these mechanisms take effect through host assembly |
| [wasmnest-test](https://github.com/7ZAI/wasmnest-test) | References this repo and both hosts through sibling paths to run real interop and cross-repo locks |

The platform does not copy, mirror or submodule this repo. The default location is the sibling `../wasmnest-lib`; `WASMNEST_LIB_ROOT` overrides it (Node resolver = platform `scripts/lib-paths.mjs`, test repo = `tests/common/repo_paths.rs::lib_root()`).

## 7. Quick Verification

This repo has **no root workspace**; commands always run inside a crate:

```bash
cd wasmnest-contract && cargo test --offline
cd ../wasmnest-host-kit && cargo test --offline
cd ../wasmnest-base && cargo test --offline
sh ../scripts/check-default-form-deps.sh --offline
```

- Every crate (including `wasmnest-wasm-core`) can be tested directly with `cargo test --offline`; no patch / escape hatch is needed any more (the SDK version dependency is gone).
- The root `.cargo/config.toml` forces `rustc-wrapper = "sccache"`; without it cargo fails immediately. This is intentional; do not bypass it.
- `jobs = 4` is a memory fallback; override it with `CARGO_BUILD_JOBS` when memory allows. **Never set `CARGO_INCREMENTAL=1`**, because sccache refuses to run.
- Cross-repo contracts and real interop are verified in the test repo's `wasmnest-test/cross-end-tests` (wire / permission-vocabulary / mDNS locks + cross-end scenarios).

## 8. Pointers

| Need | Entry point |
| --- | --- |
| Development navigation and hard constraints | [AGENTS.md](./AGENTS.md) |
| Contract package name / version source | `wasmnest-contract/src/lib.rs` |
| Core / domain WIT | `wasmnest-wasm-core/wit/core.wit` + `wit/worker.wit` and each domain's `wit/<domain>.wit` (mdns / pty / http / peer / tunnel / ws / notify / clipboard) |
| Permission vocabulary source | `wasmnest-wasm-core/src/permission.rs` |
| Main database schema | `wasmnest-host-sqlite/src/schema.sql` |
| Cross-repo locks (wire / permissions / mDNS) | Test repo `wasmnest-test/cross-end-tests/tests/{wire_drift_locks,permission_vocabulary_lock,mdns_browse_singleton_lock}.rs` |
| Platform governance locks | Platform repo's both `src-tauri/tests/` (shape / semantics / whole-core / purity locks) |
| Shared conventions across the four repos | Platform repo `docs/public/{git,commenting,testing,versioning,issues}.md` |

## 9. Project Status

- Early development, version line `0.0.1`; no external ABI compatibility obligations, so breaking changes are allowed directly, while cross-repo contracts are pinned by exact tags.
- This repo has its own tag line `lib-vX.Y.Z`; releases are pinned by the platform's `release-manifest.json` together with the contract version, `contract.packages` (per-package versions) and the WIT fingerprint.
- Versions and tags are bumped only for releases; day-to-day development does not bump.

## 10. License

[MIT](LICENSE) © 2026 7ZAI
