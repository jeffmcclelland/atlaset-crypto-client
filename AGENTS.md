# Atlaset crypto client agent instructions

Recovery and inheritance protocol work in this repository is controlled by the
Atlaset application plan. Before changing recovery, OPAQUE, wrapping, transfer,
root-proof, grant or browser-artifact code, read:

1. `/Users/abi/repos/atlaset/AGENTS.md`
2. `/Users/abi/repos/atlaset/docs/DEV_PLAN/2026-11-11-recovery-and-inheritance/CURRENT.md`
3. `/Users/abi/repos/atlaset/docs/DEV_PLAN/2026-11-11-recovery-and-inheritance/07-execution-control.md`

`CURRENT.md` is authoritative for the current milestone and next action. Do not
restart WP0 fixture research from this repository.

Work only on the milestone named by `CURRENT.md`. Completed candidate and browser
artifact checkpoints are inputs to later milestones, not invitations to redesign
or extend them. Do not publish a package, contact a reviewer, choose a hosted key
service, deploy an artifact, or claim the candidate is frozen before recorded
owner review of the exact candidate. Independent review is optional. Use focused
unit, type, build and interoperability checks; disable Sentry
uploads and external reporters for local checks, keep raw logs outside Git and
update the Atlaset `CURRENT.md` only at a coherent cross-repository checkpoint.

All browser-only secret-custody, downgrade denial, purpose separation, canonical
encoding and deterministic-vector requirements remain mandatory. A request that
conflicts with the current Atlaset milestone must be surfaced rather than silently
changing scope.
