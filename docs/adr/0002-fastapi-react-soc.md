# ADR-0002 — FastAPI + React for the SOC platform (instead of Streamlit)

- **Status:** Accepted — 2026-12-05
- **Supersedes:** specification §10 ("Streamlit + Plotly")

## Context

The SOC is the product reviewers interact with. Streamlit re-executes the whole script on every interaction, has limited layout control, and makes it hard to guarantee the specification's own requirements: *no duplicated actions or notifications on refresh*, live updates without losing state, and a clear separation between "request sent", "rule verified" and "expired".

## Decision

- **Backend:** FastAPI (typed with Pydantic, OpenAPI documented at `/api/docs`), one process on loopback behind the auth proxy. It is the single action/approval API required by spec §13.5.
- **Live updates:** server-pushed events over WebSocket (fallback: polling), so the UI reflects state changes without reruns.
- **Frontend:** React + TypeScript single-page application, built at release time and served by the API.
- **Idempotency:** every mutating call carries a client-generated `request_id`; the server deduplicates. Buttons cannot trigger duplicate actions on refresh.

## Consequences

- More code than Streamlit, but a production-grade UX, testable API contract and clean RBAC enforcement on the server (never only in the UI).
- Two build toolchains (Python, Node); the release pipeline (`infra/aws/scripts/deploy.sh`) builds both into one versioned artifact.
