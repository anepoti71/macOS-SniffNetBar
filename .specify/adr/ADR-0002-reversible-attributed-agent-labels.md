---
governs: specs/001-connection-promotion-agent
supersedes: ~
status: Proposed
date: 2026-11-09
covers:
  - decision:001-connection-promotion-agent:reversible-agent-labels
  - drift:001-connection-promotion-agent:suggest-auto-trusts
  - drift:001-connection-promotion-agent:agent-label-stored-as-user-label
---

# ADR-0002: Autonomous agent labels must be reversible and attributed

## Status
Proposed — owner chose "auto OK if reversible" during bootstrap; Constitution IV amended (v1.1.0).

## Context
`SNBPromotionAgent` applies `Trusted`/`Blocked` labels via modeling XPC `applyPromotion`, which
stores them with `setUserLabel:…scope:@"promotion"`. Observed:
- Agent labels are indistinguishable from user labels; afterwards the candidate is skipped as
  "User label exists", so agent mistakes are never revisited.
- `SNBPromotionActionSuggest` is handled like AutoPromote (label applied immediately); the
  pending suggestions list is never populated, and `approveSuggestion`/`rejectSuggestion` are
  not wired to the UI.
- "Blocked" is a label only — no network enforcement.
- Trusted IPs can be un-trusted from the menu; no explicit revert for cluster labels.

## Decision
- The agent may apply labels autonomously (AutoPromote, AutoBlock) only when:
  1. the label is stored with agent attribution, distinct from UserLabel;
  2. the user can revert it from the menu bar UI, recorded as UserOverride;
  3. the decision is in the promotion log with reason, factors, blockers.
- Suggest never applies a label before user approval.
- The agent never changes network/firewall state; any future enforcement requires a new ADR with explicit user confirmation.

## Consequences
- Positive: Autonomy with an undo path; override rate becomes a real quality signal; satisfies Constitution IV.
- Negative: Schema change in RecommendationStore (attribution); new UI for approve/reject/revert; user sees more pending items.

## Alternatives Considered
| Option | Rejected Because |
|--------|-----------------|
| Always require user confirmation | Owner prefers autonomy when reversible |
| Keep current behavior | Suggest auto-trusts silently; agent decisions masquerade as user decisions |
