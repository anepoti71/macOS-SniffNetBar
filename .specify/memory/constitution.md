<!--
Sync Impact Report (1.1.0)
- Version change: 1.0.0 → 1.1.0
- Modified principles: IV. Explainable Detection & Agent Decisions — autonomous agent
  labeling permitted when reversible, agent-attributed, and logged (owner decision during
  /at-bootstrap-from-code, 2026-11-09). MINOR: no governed artifacts depended on 1.0.0.
- Templates: no changes required.
-->
<!--
Sync Impact Report (1.0.0)
- Version change: (template) → 1.0.0
- Modified principles: none (initial ratification)
- Added principles:
  I. Least-Privilege Helper Boundary
  II. Local-First Privacy & Secret Hygiene
  III. Test-Backed Changes
  IV. Explainable Detection & Agent Decisions
  V. Responsive, Bounded Menu Bar App
- Added sections: Technical Constraints, Development Workflow, Governance
- Removed sections: none
- Templates:
  ✅ .specify/templates/plan-template.md — generic "Constitution Check" gate; no change needed
  ✅ .specify/templates/spec-template.md — no mandatory-section changes required
  ✅ .specify/templates/tasks-template.md — test/security task types already representable
  ⚠ README.md — no principle references yet; optional link to constitution
- Deferred TODOs: none
- Note: principles inferred from existing repository (README, Makefile, module layout);
  review via /at-review or amend here if any rule misstates team intent.
-->

# SniffNetBar Constitution

## Core Principles

### I. Least-Privilege Helper Boundary

- The privileged helper (`SniffNetBarHelper`) MUST be limited to packet capture,
  socket-to-PID lookup, and network interface enumeration. New root-level capability
  requires an ADR.
- All app ↔ helper communication MUST go through XPC with code-signature / Team ID
  validation in production builds.
- Development-mode helpers (`helper-dev`, team-ID bypass) MUST NOT ship in any release
  artifact (`make dmg`, `make install` with a signing identity).
- Input crossing the XPC boundary MUST be validated on the helper side.

Rationale: the helper runs as root via LaunchDaemon; any widening of its surface is a
local privilege-escalation risk.

### II. Local-First Privacy & Secret Hygiene

- Captured traffic, process data, and SQLite stores (events, trust, anomalies) MUST stay
  on the device. Outbound network calls are limited to explicitly configured providers
  (threat intel, geolocation, map tiles, local LLM endpoint).
- Third-party API keys MUST be stored in the Keychain only — never in UserDefaults,
  source, logs, or build artifacts.
- Keyless or user-configurable providers SHOULD be preferred for default behavior.
- Each new external data flow MUST be documented in the feature spec, listing what data
  leaves the machine.

Rationale: a network monitor sees everything the user does; leaking that data defeats
the product's purpose.

### III. Test-Backed Changes

- `make test` MUST pass before merge.
- New or changed logic in `Core/`, `BehaviorModel/`, `PromotionAgent/`, `ThreatIntel/`,
  and `Network/` parsing MUST be covered by tests in `SniffNetBar/Tests/`.
- Bug fixes MUST add a regression test where the defect is reproducible without
  privileged capture.
- Code paths requiring root or live capture MUST isolate pure logic so it can be tested
  without the helper.

Rationale: much of the app runs behind privileges and live traffic; testable seams keep
regressions visible.

### IV. Explainable Detection & Agent Decisions

- Every anomaly score, trust label, and promotion decision MUST record the signals that
  produced it (e.g., via `SNBPromotionLog`) so a user can see why.
- The promotion agent MAY apply labels (e.g., Trusted, Blocked) autonomously only when
  the action is reversible from the UI, attributed to the agent (distinguishable from user
  decisions), and logged with its factors. Irreversible or system-affecting actions
  (deleting data, changing firewall/network state) MUST require explicit user confirmation.
- LLM output (e.g., Ollama) MUST be parsed and validated against an expected schema;
  invalid output MUST fall back to deterministic policy, never to "trusted".
- Changes to heuristics or agent policy MUST define how quality is evaluated
  (eval plan) before release.

Rationale: false "trusted" labels hide threats; unexplained flags erode user trust.

### V. Responsive, Bounded Menu Bar App

- The main thread MUST NOT perform capture, disk I/O, network, or model inference work.
- In-memory collections fed by traffic (connections, trusted IP groups, caches) MUST have
  configurable upper bounds.
- External lookups MUST be rate-limited and cached to respect provider quotas.
- The UI remains menu-bar only unless an ADR approves a windowed interface.

Rationale: the app runs continuously in the background; unbounded growth or UI stalls
make it unusable.

## Technical Constraints

- Platform: macOS (current minimum documented in README); Objective-C with Makefile-based
  build; libpcap for capture; SQLite for persistence; XPC for process separation.
- New languages, frameworks, or build systems require an ADR.
- Code signing configuration lives in `CODESIGN_IDENTITY` / `Makefile.local`; signing
  identities and certificates MUST NOT be committed.

## Development Workflow

- Features follow the Arpinine Harness flow: spec (`.specify/specs/<NNN-slug>/spec.md`,
  product intent only) → plan (`plan.md`, module boundaries and dependency rules) →
  implement with TDD → audit for drift.
- Architectural decisions and drift resolutions are recorded as ADRs in `.specify/adr/`.
- Changes touching the helper, XPC interfaces, Keychain handling, or external data flows
  REQUIRE security review before merge.
- Lessons from retros are captured as rules in `.specify/rules/`.

## Governance

- This constitution supersedes conflicting practices in the repo. Specs, plans, and
  reviews MUST check compliance; deviations MUST be justified in the plan's Complexity
  Tracking or an ADR.
- Amendments: propose a change to this file with rationale; update dependent templates in
  the same change; record the Sync Impact Report at the top.
- Versioning: MAJOR for removed/redefined principles, MINOR for added principles or
  materially expanded guidance, PATCH for clarifications.
- Compliance is reviewed at plan time (Constitution Check), at implementation review,
  and during `/at-audit`.

**Version**: 1.1.0 | **Ratified**: 2026-11-09 | **Last Amended**: 2026-11-09
