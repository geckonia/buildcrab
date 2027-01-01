# AGENTS.md — buildcrab

buildcrab is the Rust build engine replacing obs-build: prepare a minimal container root, install dependencies, run the recipe tool inside the prepared root, and return artifacts. Recipe formats are pluggable backends behind a core trait/registry; the engine does not schedule, sign, or publish — scheduler/dispatch/publisher decisions are the `buildcrab-scheduler` crate (docs/scheduler-publisher.md), signing stays with the signer.

## Contributing

- Every change goes through a pull request from a branch, reviewed by a human. No direct pushes to main.
- Commits are atomic, one concern per commit. Never a revert commit on a PR — fold fixes into the introducing commit (`--fixup` + autosquash). Push lease-guarded.
- Commit subjects are Conventional: `type(scope): imperative lowercase subject`, ~72 cols. The COMMIT subject is what is checked, not just the PR title. Split so the type matches what the commit does (a test rename is `test:`, dead-code removal is `refactor:`) — never bundle two concerns under one mismatched title.

## Before pushing

- Run the adversarial review (OCR) over the exact final diff. Fix what it finds, then one verification re-OCR, then push.
- Full local gate on the final tree: `cargo fmt --check`, `cargo clippy --all-targets --features gen,dev-validate,e2e-live -- -D warnings`, `cargo clippy -p buildcrab-scheduler --target x86_64-pc-windows-msvc --all-targets --locked -- -D warnings` (the Windows-target leg catches cfg-collapsed lints the host leg cannot see; it is scoped to the scheduler crate, whose tree cross-checks without a Windows SDK — the workspace leg stays with the native Windows CI job), `cargo test --locked`, `cargo test --locked --features gen --bin buildcrab-gen`, `cargo test --locked --features dev-validate --bin dev-validate`, `cargo test --locked --features e2e-live --bin e2e-live` (plain workspace test silently skips the feature-gated bins), `cargo bench --locked --workspace --no-run`. All green before pushing; CI on the pushed head is the arbiter.
- Regenerate `man/` and `completions/` with the generator and commit the result; CI fails on drift. Generated files are listed in `.narration-allowlist`; a new generated file gets an entry there.
- Version bumps go through `scripts/bump-version.sh X.Y.Z`; never edit version surfaces by hand.
- New behaviour gets a test. Tests live at the proper level; don't duplicate coverage buildcrab already has.
- Embedded shell is allowlisted in `shell-allowlist.txt` and only shrinks: engine logic is a typed argv invocation, a typed executor operation, or inherent recipe shell. `cargo run -p buildcrab --features dev-validate --bin dev-validate -- shell-gate` judges the counts; a removal shrinks its entry in the same change. Host-side harness judgement lives in typed code (the feature-gated `dev-validate` bin: dev loop, `shell-gate`, `corpus-check`), not in new shell.

## Rules that bind this repo

- The core carries no distro assumptions: version constraints, architecture names, distro identifiers, and output kinds are opaque strings the backend owns. Distro-specific environment preparation belongs to the backend, not the core.
- A format is claimed only when its backend's dual-run corpus is clean; unsupported fails loudly, never silently.
- Dev validation is fixture/unit, gate at most 5 minutes. Corpus is weekly/on-demand integration evidence, not a per-change gate. Variants are parameterised rows sharing one corpus.
- Detection returns a backend only for a unique match; ambiguity is surfaced for explicit selection, never resolved by registration or id order.
- Observability: stages time themselves through `buildcrab-core::metrics`, events count by backend/result; a new stage or backend records counters in the same change.

## Follow-ups

- Blocking findings stay on the PR. Anything else — a follow-up, a nit, a future improvement — gets filed as a GitHub issue so it is not lost. Check for duplicates first; link the existing issue instead of opening a new one.

## Merging

- Rebase-only. One approving review from a human with write access, all required checks green on the head, no standing CHANGES_REQUESTED, not a draft.
- A CHANGES_REQUESTED stands until a new review supersedes it. One human approval dismisses the other human's standing CHANGES_REQUESTED, once every blocker verifies fixed at the current head.

## Docs

- Code comments state current fact/why, short; no narration. CI scans added comments with `geckonia/shared-ci-actions/narration-check`; the checker lives in that repository, not in this tree. Docs describe the current state only: facts, no prose, no history, no dates, no who decided it. Samples use generic words. Gaps live in issues, not in the doc.
- `docs/design.md` defines the scope: what gets implemented and what stays out.
