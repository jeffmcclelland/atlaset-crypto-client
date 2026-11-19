# Atlaset crypto client agent instructions

Recovery and inheritance protocol work in this repository is controlled by the
Atlaset application plan. Before changing recovery, OPAQUE, wrapping, transfer,
root-proof, grant or browser-artifact code, read:

1. `/Users/abi/repos/atlaset/AGENTS.md`
2. `/Users/abi/repos/atlaset/docs/DEV_PLAN/2026-11-11-recovery-and-inheritance/CURRENT.md`
3. `/Users/abi/repos/atlaset/docs/DEV_PLAN/2026-11-11-recovery-and-inheritance/07-execution-control.md`

`CURRENT.md` is authoritative for the current milestone and next action. Do not
restart WP0 fixture research from this repository.

For M1, implement only the versioned candidate protocol and public vectors named
there. Do not publish a package, contact a reviewer, choose a hosted key service,
or claim the candidate is frozen before independent review. Use focused unit,
type, build and interoperability checks; keep raw logs outside Git and update the
Atlaset `CURRENT.md` only at the coherent cross-repository checkpoint.

All browser-only secret-custody, downgrade denial, purpose separation, canonical
encoding and deterministic-vector requirements remain mandatory. A request that
conflicts with the current Atlaset milestone must be surfaced rather than silently
changing scope.
