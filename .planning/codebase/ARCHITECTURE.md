# Architecture

**Analysis Date:** 2026-12-27

**Overall:** Layered, stateless CLI. `docs/ARCHITECTURE.md` has the module map and is accurate.

- `usnpw/cli/` parses arguments into frozen request objects (`core/models.py`)
- `core/password_service.py` and `core/username_service.py` validate and orchestrate
- `core/password_engine.py` holds randomness and encoders; `core/username_*.py` hold pools, schemes and platform rules

**What this means for a GUI:** the service functions take a request and return a result with no printing, so a second front end can use them unchanged.
