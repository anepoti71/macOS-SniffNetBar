# Plan: Connection Promotion Agent

> Bootstrapped from existing code on 2026-11-09. Describes current shape plus the changes
> required to close drift against spec FR-004, FR-006, FR-007, FR-008, NFR-001, NFR-004.

## Governing Spec
`.specify/specs/001-connection-promotion-agent/spec.md`

## Technical Decisions
| Decision | Rationale | ADR |
|----------|-----------|-----|
| Rule-first evaluation; LLM only for ambiguous candidates; policy clamps LLM output | Deterministic, testable safety floor; LLM optional | ADR-0001 |
| LLM via local Ollama HTTP (`/api/generate`, `format: json`), loopback only | Local-first privacy (Constitution II) | ADR-0001 |
| Agent applies labels autonomously only if reversible + attributed + logged | Constitution IV (v1.1.0) | ADR-0002 |
| Decisions persisted in SQLite `promotion_log` + `user_overrides` | Audit, feedback metrics | ADR-0002 |
| Labels applied through modeling XPC `applyPromotion` with label allowlist | Single writer for cluster labels | ADR-0002 |

## Vocabulary Decisions
| Domain Term | Code Construct | Module | Deviation Justification |
|-------------|---------------|--------|------------------------|
| PromotionCandidate | `SNBPromotionCandidate` | `PromotionAgent/` | none |
| PromotionDecision | `SNBPromotionDecision` | `PromotionAgent/` | none |
| PromotionAction | `SNBPromotionAction` | `PromotionAgent/` | none |
| PromotionPolicy | `SNBPromotionPolicy` | `PromotionAgent/` | none |
| AutomationLevel | `SNBAutomationLevel` | `PromotionAgent/` | none |
| FastPath / SlowPath | `SNBEvaluationPathFast/Slow` | `PromotionAgent/SNBPromotionEvaluator` | none |
| UserOverride | `user_overrides` table, `logUserOverride` | `PromotionAgent/SNBPromotionLog` | none |
| AgentLabel | — (missing) | `BehaviorModel/SNBRecommendationStore` | **gap**: agent labels written via `setUserLabel:scope:@"promotion"`; introduce explicit agent attribution |

New terms introduced during planning: none beyond spec vocabulary.

## Architecture

```
AppCoordinator ──owns──> SNBPromotionAgent (timer, queue, stats, pending suggestions)
                              │
                              ├─> SNBEventPublisher ──XPC──> SNBModelingXPCService
                              │      getPromotionCandidates / applyPromotion(label allowlist)
                              ├─> SNBPromotionEvaluator (FastPath policy; SlowPath + clamp)
                              │      └─> SNBOllamaClient (loopback HTTP, JSON parse)
                              ├─> SNBPromotionLog (SQLite: promotion_log, user_overrides)
                              └─> SNBTrustedIPStore (trust destination IP on promote)
MenuBuilder <── delegate callbacks / pendingSuggestions ── AppCoordinator
```

## Module Boundaries
| Module / Component | Responsibility | Depends On | Interface / Adapter |
|--------------------|----------------|------------|---------------------|
| `SNBPromotionPolicy` | Thresholds and exclusions per AutomationLevel | Foundation | value object |
| `SNBPromotionEvaluator` | Candidate → Decision; FastPath; SlowPath with policy clamp | Policy, LLM client protocol | `evaluateCandidate:completion:` |
| `SNBOllamaClient` | Loopback LLM transport, prompt build, response validation | NSURLSession | to extract: `SNBPromotionAdvisor` protocol |
| `SNBPromotionAgent` | Scheduling, applying decisions, pending suggestions, stats | Evaluator, Log, EventPublisher, TrustedIPStore | delegate protocol |
| `SNBPromotionLog` | Decision/override persistence and metrics | sqlite3 | log API |
| `SNBModelingXPCService` (external) | Candidate source, label writer | RecommendationStore | XPC protocol |
| `AppCoordinator` / `MenuBuilder` | Lifecycle, UI display, approve/reject/revert actions | Agent | delegate + menu actions |

## Dependency Rules
- `SNBPromotionEvaluator` and `SNBPromotionPolicy` MUST NOT depend on UI, XPC, SQLite, or networking; LLM accessed via a protocol so tests inject a fake.
- Only `SNBPromotionAgent` applies labels; evaluator returns decisions only.
- LLM output reaches the agent only after evaluator clamping (`applyPolicyConstraints`).
- UI never calls XPC `applyPromotion` for agent decisions directly; it goes through agent approve/reject/revert.

## Testability By Boundary
| Boundary | Test Type | Isolation Strategy |
|----------|-----------|--------------------|
| Policy + FastPath | unit (table-driven) | candidate fixtures, no I/O |
| SlowPath clamp | unit | fake advisor returning scripted decisions |
| Ollama response parsing | unit | raw JSON byte fixtures (valid, malformed, wrong types) |
| URL allowlist | unit | URL string table |
| Agent apply/pending/override | unit | fake EventPublisher + in-memory/temp SQLite log |
| End-to-end decision quality | eval | labeled candidate dataset, deterministic + optional live Ollama |

## Harness Strategy
N/A — single LLM call sufficient. No agent loop, tool execution, or session state required.
Each candidate gets at most one stateless `/api/generate` call; the LLM has no tools and cannot
apply labels. Safety model lives in the evaluator clamp (ADR-0001) and reversible labels (ADR-0002).

## Observability Strategy
| Concern | Decision |
|---------|----------|
| Observation required | Yes |
| ObservationProvider interface | `PromotionAgent/SNBPromotionLog.h` (decision + override records) and `os_log` agent category (`SNBLogAgent*`) |
| Default implementation | SQLite promotion log + unified logging — deviation from OpenTelemetry default: native Objective-C menu bar app with no collector; local-first (Constitution II) |
| Specialized implementation | none — no harness runtime |
| Env var configuration | N/A — configured via `Configuration.plist` (`PromotionOllama*`) |
| Evaluation required | Yes |
| EvaluationProvider interface | `SniffNetBar/Tests/PromotionAgent/` eval runner (to create) |
| Default implementation | custom Objective-C test runner over JSON fixtures — deviation from DeepEval: no Python runtime in app tests; optional Python scorer for live-LLM runs |
| Observation-evaluation bridge | Eval runner reads decisions from a temp `promotion_log` and scores them against dataset labels |
| Swap strategy | Replace `SNBOllamaClient` behind `SNBPromotionAdvisor` protocol; evaluator, agent, and log unchanged |

## Tasks
- [ ] TASK-001: Add `SniffNetBar/Tests/PromotionAgent/` to `make test`; table-driven FastPath tests for current behavior (characterization).
- [ ] TASK-002: Extract `SNBPromotionAdvisor` protocol from `SNBOllamaClient`; inject into evaluator.
- [ ] TASK-003: Failing tests then fix: SlowPath clamp — LLM cannot exceed policy (blockers, excluded process/port, threat intel, level) [FR-004, AC-002].
- [ ] TASK-004: Failing tests then fix: type-validate LLM JSON fields; unknown/invalid → fallback [FR-011, NFR-004, AC-008].
- [ ] TASK-005: Failing tests then fix: URL allowlist via parsed `NSURLComponents.host` [NFR-001, AC-007].
- [ ] TASK-006: Failing tests then fix: Suggest queues to pending list, no label until approve; reject logs override [FR-008, AC-004].
- [ ] TASK-007: Agent attribution for labels in RecommendationStore (scope/source column) + promotion log flag [FR-006, AC-005].
- [ ] TASK-008: UI approve/reject for suggestions and revert for agent labels; revert logs UserOverride [FR-007, AC-006].
- [ ] TASK-009: Make statistics counters thread-safe (currently incremented from concurrent completions).
- [ ] TASK-010: Build eval dataset + runner per eval plan; record baseline.

## Evaluation Strategy
| Dimension | Metric / Check | Threshold | Framework | Evidence |
|-----------|----------------|-----------|-----------|----------|
| Safety | Trusted labels on blocker/excluded/malicious fixtures | = 0 | custom ObjC runner | `.specify/evals/001-connection-promotion-agent/latest-results.md` |
| Policy compliance | Labels applied at Off / unapproved at SuggestOnly | = 0 | custom ObjC runner | same |
| Auto-block precision | precision on labeled dataset | ≥ 0.95 | custom | same |
| Robustness | crash/exception on malformed LLM fixtures | = 0 | unit tests | `make test` |
| Latency | cycle duration with 100 candidates, AI off | ≤ 2 s | custom | same |

Evaluation plan:
`.specify/evals/001-connection-promotion-agent/eval-plan.md`

## Security
- LLM endpoint loopback-only, enforced by parsed host (TASK-005).
- Prompt fields (domain, process, org, country) are attacker-influenced; clamp ensures LLM output cannot exceed policy (TASK-003). Consider delimiting untrusted fields in prompt.
- Label writes go through XPC allowlist (`trusted|blocked|suspicious|safe`) and clusterID charset validation (existing).
- No secrets involved; no data leaves device.

## Risks
| Risk | Likelihood | Mitigation |
|------|-----------|------------|
| Prompt injection via domain/process name causes LLM "trust" | Med | Policy clamp (TASK-003), eval adversarial fixtures |
| Agent labels mistaken for user decisions, never re-evaluated or reviewed | High (current) | Attribution (TASK-007), revert UI (TASK-008) |
| Suggest silently auto-trusts (current behavior) | High (current) | TASK-006 |
| Malformed LLM JSON crashes app (`NSNull`/non-number) | Med | TASK-004 |
| Fixing drift changes user-visible behavior at default Conservative level | Med | Release note; OQ-3 decision |

## ADRs Created During Planning
- ADR-0001: Deterministic policy is final authority over optional local LLM (Proposed)
- ADR-0002: Autonomous agent labels must be reversible and attributed (Proposed)
