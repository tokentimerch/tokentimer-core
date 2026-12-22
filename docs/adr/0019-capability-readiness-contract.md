# ADR-0019: Derive capability readiness from stored evidence

## Status

Proposed (2026-12-22). First step for
[workspace readiness](https://github.com/tokentimerch/tokentimer-core/issues/505).

## Context

Each part of the product reported health in its own words. A saved
configuration, a recent run and a proven result could all look healthy, and
an operator had to visit several pages to find out what to fix.

## Decision

One contract describes every capability: a state, a stable reason code, the date
of the last check, the date it stops being proof and one next step. See
[Capability readiness](../CAPABILITY_READINESS.md).

- **Sources report facts, and the contract derives the state.** A source cannot
  return `ready` itself. Without a recent end-to-end result, the state is
  `not_verified`.
- **An unconfirmed result comes before a failure.** Its next step is always to
  verify, because repeating the action could apply it twice.
- **Availability is separate from state.** A feature the edition, plan or
  deployment does not offer has a reason and no state.
- **Reading never acts.** The route reads PostgreSQL only.
- **States are closed; capability ids and reason codes are open.** Capabilities
  and reasons are registered, so a new source needs no change to the route, the
  schema or the panel.
- **Results of channel tests are stored.** Migration 141 keeps the latest test per
  destination under a SHA-256 digest. It stores no address, secret or message.

## Alternatives considered

- Store the state. It would go stale as evidence ages, and would need a job to
  correct it.
- Test every connection when the page opens. This would send messages and call
  providers each time, and slow the page down.
- Reuse the onboarding steps. They record that someone finished a step, which does
  not prove that the capability still works.

## Consequences

A capability can become `not_verified` without any change, because its proof
expired. The delays are part of the contract and are listed in the reference.
Reason codes cannot be renamed. Editions that keep their own copy of the
Control Center page or route must adopt the same contract.
