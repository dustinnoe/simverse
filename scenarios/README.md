# Local Scenarios

Place your private or custom YAML/JSON scenario files in this directory. Everything in `scenarios/` except this `README.md` is gitignored.

- Ready-to-run shipped scenarios live in `examples/scenarios/`.
- In Docker Compose, this directory is mounted read-only at `/etc/simverse/scenarios/local/` alongside the baked-in examples at `/etc/simverse/scenarios/examples/`.
- Load a local scenario at startup with `-scenario scenarios/<your-file>.yaml` (or `SIMVERSE_SCENARIO=/etc/simverse/scenarios/local/<your-file>.yaml`), or dynamically via `POST /_admin/seed`.
