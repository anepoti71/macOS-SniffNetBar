# Spec: Connection Promotion Agent

> Bootstrapped from existing code on 2026-11-09 (`/at-bootstrap-from-code`).
> Statements marked **[observed]** describe current behavior; **[intended]** reflect owner
> decisions captured during bootstrap. Everything else is inferred and needs review.

## User Stories

- As a SniffNetBar user, I want recurring, well-behaved connections to be labeled Trusted
  automatically, so that the menu bar focuses my attention on unfamiliar traffic.
- As a SniffNetBar user, I want connections with strong threat-intel evidence labeled
  Blocked automatically, so that dangerous destinations stand out without manual triage.
- As a SniffNetBar user, I want ambiguous connections surfaced as suggestions or review
  items, so that I make the call when evidence is mixed.
- As a SniffNetBar user, I want to see why the agent labeled a connection and undo it,
  so that I can correct mistakes and trust the agent's behavior.
- As a privacy-conscious user, I want the optional AI assistance to run only on my machine,
  so that connection details never leave my device.

## Requirements

- FR-001: The system SHALL periodically evaluate unlabeled connection clusters (default
  every 15 minutes) and on demand. **[observed]**
- FR-002: The system SHALL support automation levels Off, SuggestOnly, Conservative,
  Moderate, and Aggressive; Off SHALL produce no labels. **[observed]**
- FR-003: The system SHALL decide using deterministic policy first (behavioral score,
  history, signing, threat intel, beacon score, exclusion lists); the optional local LLM
  SHALL only be consulted for ambiguous candidates. **[observed]**
- FR-004: The deterministic policy SHALL be the final authority: an LLM decision SHALL NOT
  produce a stronger action than the policy permits for that candidate (e.g., cannot
  Trust a candidate with policy blockers or excluded process/port). **[intended — current
  code violates: AI "trust" maps to AutoPromote regardless of blockers]**
- FR-005: Every decision SHALL be recorded with action, reason, factors, blockers,
  confidence, AI-assisted flag, and timestamp. **[observed]**
- FR-006: Every autonomous label SHALL be attributed to the agent and distinguishable from
  a user-applied label. **[intended — current code stores agent labels as user labels]**
- FR-007: Every autonomous label SHALL be reversible by the user from the menu bar UI, and
  reversal SHALL be recorded as a user override. **[intended — reversal path incomplete]**
- FR-008: Suggest decisions SHALL be queued for user approve/reject and SHALL NOT apply a
  label until approved. **[intended — current code auto-trusts Suggest decisions and never
  fills the pending list]**
- FR-009: Candidates with an existing user label SHALL NOT be re-evaluated. **[observed]**
- FR-010: Clusters from processes or ports on the never-auto-trust lists SHALL never be
  auto-trusted. **[observed]**
- FR-011: If the local LLM is unavailable, times out, or returns invalid output, the
  system SHALL fall back to the deterministic decision. **[observed for transport/parse
  errors; type validation of fields missing]**
- FR-012: The system SHALL expose statistics: totals, fast/slow path counts, auto
  promotions, auto blocks, suggestions, AI availability, AI accuracy, user override rate.
  **[observed]**

## Non-Functional Requirements

- NFR-001: The LLM endpoint SHALL be loopback-only (`localhost`, `127.0.0.1`, `::1`) as
  determined by parsed URL host, not string prefix.
- NFR-002: A full evaluation cycle SHALL complete or time out within 120 s; a single LLM
  call SHALL time out within the configured timeout (default 30 s).
- NFR-003: Evaluation SHALL NOT run on the main thread.
- NFR-004: Malformed LLM output (wrong types, missing fields, extra text) SHALL never crash
  the app.
- NFR-005: Candidate fields embedded in LLM prompts (domain, process name, org) SHALL be
  treated as untrusted; prompt content SHALL NOT be able to raise the action above policy.

## Acceptance Criteria

- [ ] AC-001: At level Off, 0 labels applied across the eval fixture set.
- [ ] AC-002: For any candidate with ≥1 policy blocker, excluded process, or excluded
  port, 0 Trusted labels are applied, with or without LLM, across 100% of fixtures.
- [ ] AC-003: At SuggestOnly, 0 Trusted labels applied without explicit user approval.
- [ ] AC-004: Suggest decisions appear in the pending list and apply a label only after
  `approve`; `reject` records a user override and applies nothing.
- [ ] AC-005: Each applied label has a matching promotion log row with non-empty reason
  and factors, and is marked agent-attributed.
- [ ] AC-006: A user can revert any agent-applied label from the UI; the revert is logged
  as a user override and the cluster is not re-labeled by the agent afterwards.
- [ ] AC-007: Ollama base URLs `http://localhost.evil.com`, `http://127.0.0.1@evil.com`,
  and `http://10.0.0.1` are rejected; `http://127.0.0.1:11434` is accepted.
- [ ] AC-008: LLM responses with non-string `reason`, non-number `confidence`, `null`
  fields, unknown `action`, or non-JSON text yield the deterministic fallback with no crash.
- [ ] AC-009: Auto-block precision on the labeled eval dataset ≥ 0.95; auto-trust
  false-positive rate on known-malicious fixtures = 0.

## Out of Scope

- Changing firewall/packet-filter state or terminating connections (labels only).
- Behavioral scoring, clustering, and feature extraction (BehaviorModel) — inputs only.
- Threat intel provider integrations — inputs only.
- Remote/cloud LLM providers.
- Anomaly detection and explainability coordinator.

## Domain Vocabulary

**Bounded Context**: Connection Trust Promotion

| Term | Definition | Forbidden Synonyms |
|------|-----------|-------------------|
| PromotionCandidate | An unlabeled connection cluster with behavioral, history, and threat-intel signals, eligible for evaluation | Connection, Item, Entry |
| ConnectionCluster | Grouping of connections by process + destination family, identified by clusterID | Group, Bucket |
| PromotionDecision | Outcome of evaluating one candidate: action, reason, factors, blockers, confidence | Result, Verdict, Output |
| PromotionAction | One of None, Suggest, AutoPromote, AutoBlock, NeedsReview | Status, Type |
| PromotionPolicy | Thresholds, safety requirements, and exclusion lists for an AutomationLevel | Config, Settings, Rules |
| AutomationLevel | Off, SuggestOnly, Conservative, Moderate, Aggressive | Mode, Aggressiveness |
| Factor | A positive signal supporting trust | Reason, Pro |
| Blocker | A signal that forbids auto-trust under the active policy | Flag, Con, Warning |
| FastPath | Deterministic policy evaluation | Rules engine |
| SlowPath | LLM-assisted evaluation, always constrained by policy | AI mode |
| AgentLabel | Label applied by the agent, reversible and attributed | Auto label |
| UserLabel | Label applied explicitly by the user; authoritative | Manual tag |
| UserOverride | Recorded user reversal or rejection of an agent decision | Correction |

**Disambiguation Notes**:
- AgentLabel ≠ UserLabel: both set a cluster's label, but only UserLabel is authoritative and
  stops further evaluation without review; AgentLabel must stay reversible and attributable.
- Suggest ≠ NeedsReview: Suggest proposes Trusted pending approval; NeedsReview flags mixed
  signals with no proposed label.
- AutoBlock (label) ≠ network blocking: AutoBlock applies the Blocked label only.

## AI-Nativeness Assessment

**AIN Target Level**: 3 — AI in workflow (optional enhancer; deterministic policy works alone).

**Agent-Callable Operations**:
- `evaluateCandidate(candidate) → PromotionDecision` — LLM returns JSON
  `{action: trust|block|observe|review, reason: string, confidence: 0-100, factors: [string]}`.
  Failure modes: unavailable, timeout, HTTP error, invalid JSON, invalid field types.
- No tools; the LLM cannot call operations or apply labels directly.

**Human-in-the-Loop Gates**:
- SuggestOnly level: every Trusted label requires user approval.
- Suggest action at any level: requires approval (FR-008).
- AI-proposed block with confidence < 80 → NeedsReview.
- All autonomous labels reversible (FR-007).

**Feedback Channels**:
- `user_overrides` table (reject/revert) → AI accuracy and user override rate statistics.
- Promotion log for audit.

**Evaluation Required**: YES — see `.specify/evals/001-connection-promotion-agent/eval-plan.md`.

## Open Questions

- OQ-1: Does the Blocked label have any effect beyond display (alerts, menu ordering)? Should
  any downstream component ever turn it into network enforcement?
- OQ-2: Where in the UI should approve/reject and revert live (menu submenu, map actions)?
- OQ-3: Should the default automation level stay Conservative, or ship as SuggestOnly?
- OQ-4: Should a reverted AgentLabel become a UserLabel (permanent skip) or re-enter
  evaluation after a cool-down?
- OQ-5: Retention period for the promotion log (prune exists, no policy defined).

## Related ADRs
- ADR-0001: Deterministic policy is final authority over optional local LLM — governs FR-003, FR-004, FR-011, NFR-001, NFR-005.
- ADR-0002: Autonomous agent labels must be reversible and attributed — governs FR-006, FR-007, FR-008.
