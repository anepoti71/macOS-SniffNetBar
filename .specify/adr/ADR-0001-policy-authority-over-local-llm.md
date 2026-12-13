---
governs: specs/001-connection-promotion-agent
supersedes: ~
status: Proposed
date: 2026-11-09
covers:
  - decision:001-connection-promotion-agent:policy-authority-over-llm
  - drift:001-connection-promotion-agent:llm-trust-bypasses-blockers
  - drift:001-connection-promotion-agent:loopback-prefix-check
---

# ADR-0001: Deterministic policy is final authority over optional local LLM

## Status
Proposed — inferred from code during bootstrap; owner confirmed LLM is an optional enhancer.

## Context
`SNBPromotionEvaluator` runs a deterministic FastPath and routes ambiguous candidates (score
60–89 or mixed signals) to a local Ollama model. Observed:
- LLM `"trust"` maps to `AutoPromote`; `applyPolicyConstraints` only downgrades it at
  SuggestOnly. At Conservative (default) the LLM can trust candidates the FastPath blocked.
- The prompt embeds attacker-influenced strings (destination domain, process name, ASN org).
- Response fields are not type-checked (`confidence` as `NSNull`/string can crash).
- The loopback allowlist uses `hasPrefix`, accepting `http://localhost.evil.com` and
  `http://127.0.0.1@evil.com`.

## Decision
- The LLM is advisory. Its decision is clamped so the final action never exceeds what the
  deterministic policy permits for that candidate: no Trust with any blocker, excluded
  process/port, or threat-intel signal; respect AutomationLevel; low-confidence block →
  NeedsReview.
- Invalid or untyped LLM output falls back to the FastPath decision.
- The LLM endpoint is loopback-only, validated on the parsed URL host.
- The LLM receives no tools and cannot apply labels.

## Consequences
- Positive: Safety floor is deterministic and unit-testable; prompt injection cannot raise trust; app works fully without Ollama.
- Negative: LLM can only refine within policy bounds — fewer autonomous trusts in ambiguous range; more Suggest/NeedsReview items for the user.

## Alternatives Considered
| Option | Rejected Because |
|--------|-----------------|
| LLM decides freely in ambiguous range (current) | Prompt-injectable; bypasses blockers; violates Constitution IV |
| Remove LLM entirely | Owner wants it as optional enhancer for explanations/refinement |
| Remote LLM provider | Violates Constitution II (local-first) |
