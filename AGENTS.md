**OWNER SECURITY-FIRST DIRECTIVE (10-30-2026): SECURITY IS PRIORITY #1.** For every task, repository, agent, PR, CI workflow, and release, security takes precedence over features, speed, performance, cost, convenience, Rust migration, and backlog closure. Triage vulnerabilities, exposed secrets, privacy/access risks, supply-chain threats, CI/release integrity, and recovery hazards first. Never bypass security checks, required reviews, least privilege, privacy boundaries, or safe rollback to finish other work. Block unsafe merges, publication, deployments, and false security-issue closures. Preserve stricter local rules; this policy does not authorize destructive operations or public disclosure of private findings.

# Repository agent instructions

## Canonical guidebook (active policy)

Before making substantive changes, retrieve and read the **complete** current `GUIDEBOOK.md` from the default branch of [Cucklord420/Toe-Tickling](https://github.com/Cucklord420/Toe-Tickling/blob/main/GUIDEBOOK.md). Record the policy revision actually read; do not treat a URL or stale snapshot as evidence of intake. The last reviewed checkpoint is [v1.2.1 at `38433af6`](https://github.com/Cucklord420/Toe-Tickling/blob/38433af6ab609c6b23b0863a0b093e57516e3e5e/GUIDEBOOK.md) (10-16-2026). The checkpoint is a fallback/review reference; check for later canonical changes before acting. Follow the guide within the actual platform instruction hierarchy and preserve stricter project-specific safety rules.

All **new executable code and tests must be Rust** (including automation and validators); existing non-Rust components remain until their behavior can be preserved and an authorized migration verified. Declarative files and documentation retain their appropriate formats. Inspect the real repository and tests, preserve licenses/privacy, use isolated reviewable branches, and do not claim unrun tests, live deployment, or guidebook adoption without observed evidence.

## Local constraints

Preserve upstream uYouPlus contributors' licenses, notices, and inherited iOS build logic. Do not add downloaded proprietary IPA/payloads or assume an iOS device/build runner is available. Validate any Rust input/URL port against the existing build-script behavior; do not remove the original build path without verified parity.


## Explicit owner-directed additions — all repositories (11-24-2026)

When the owner explicitly directs an addition to a repository or project, execute the requested change rather than stopping at a plan, issue, or draft. For clearly requested, sanitized, non-executable documentation and instruction additions, the owner's instruction authorizes a direct update to an unprotected canonical default branch where actual permissions and repository rules permit it; no repeated approval is needed. This extends the earlier Tech-only documentation exception to every owned repository. Preserve all existing content and use a fresh expected-head, non-force fast-forward update, inspect concurrent work and verify the exact saved content. For protected branches, executable changes, or required checks/reviews, use the applicable review workflow and report any genuine blocker. Never bypass protections, validation, security, privacy, licensing, or authorization, and never infer permission for deployment, publication, purchases, destructive operations or unrelated changes.

## Mandatory final FMEA — all tasks (11-24-2026)

For EVERY task, subtask, project, repository, workflow, automation, decision, recommendation, change and deliverable, perform a proportionate Failure Mode and Effects Analysis (FMEA). Identify material failure modes, causes, effects, severity, occurrence/likelihood, detectability, existing controls, mitigation, verification evidence, rollback where applicable, residual risk and unresolved blockers. Prioritize severe consequences regardless of aggregate score; use qualitative or justified numeric ratings and mark unknowns rather than inventing evidence. Assess risks before consequential actions, reassess changed evidence, implement and verify authorized mitigations, and stop unsafe actions while continuing independent safe work.

At the very end of every delivered result include a **Final FMEA** section, concise for simple tasks and a structured risk register for complex or high-risk work. Preserve existing safety, privacy, review, source, test and notification requirements. If a run's existing contract requires silence, conduct the final FMEA internally and notify only when the existing material-risk or coverage criteria are met. Do not confuse analysis with verification or claim unverified completion.

## No hardcoding of secrets or changeable settings

- Never hardcode or expose secrets, API keys, credentials or private data, even in private repos, examples, defaults, tests, logs, CI or client bundles. Use only non-sensitive references in Git. Supply secrets from an approved secret store to the authorized runtime. If unavailable, stop the affected operation with a redacted error.
- Resolve versions, app and model choices, paths, hosts, ports, URLs, IDs and other changeable values from one trusted source per setting. Keep private settings outside Git. Use validated configuration, release or package metadata, or supported capability discovery. Respect explicit selections. Reject invalid, ambiguous or untrusted targets. Never guess, silently switch providers or fetch an unchecked `latest`.
- Preserve documented protocol and safety constants, compatibility constraints, lockfiles and verified integrity pins in their authoritative locations. Review and test updates there. Check changed code and generated output for leaks and duplicate values. Test alternate, missing, invalid and offline inputs with synthetic data, preserve working behavior and record any remaining exceptions. Apply this when creating or importing a repository and when updating existing code.
