# Repository Guidelines

## Project Structure & Module Organization
`src/lib.rs` is the crate entry point and wires the proxy pipeline. Core protocol and routing modules live in `src/` (`http.rs`, `socks.rs`, `dns.rs`, `virtual_dns.rs`, `socket_transfer.rs`). CLI entry points are in `src/bin/main.rs` (`tun2proxy-bin`) and `src/bin/udpgw_server.rs`. Platform-specific build helpers live at the repo root (`build-apple.sh`, `build-android.sh`) and under `apple/`. Test automation is in `tests/`; `tests/tests.py` covers end-to-end proxy behavior, while `tests/manual-tests/` holds manual repro scripts.

## Build, Test, and Development Commands
Use the same commands enforced in CI:

- `cargo check --verbose` verifies the crate quickly.
- `cargo fmt --all -- --check` enforces formatting.
- `cargo clippy --all-targets --all-features -- -D warnings` treats lint warnings as failures.
- `cargo build --verbose` builds the default binaries.
- `cargo build --release` produces the release binary used by integration tests.
- `python -m venv venv && source venv/bin/activate && pip install -r tests/requirements.txt && python tests/tests.py` runs Python integration tests.
- `sudo SOCKS5_SERVER=<ip:port> HTTP_SERVER=<ip:port> ./tests/run-tests.sh` runs the Dockerized test path. This changes system routes and requires root.

## Coding Style & Naming Conventions
This project uses Rust 2024. Format with `rustfmt`; `rustfmt.toml` sets `max_width = 140`. Follow standard Rust naming: modules/functions in `snake_case`, types/traits in `CamelCase`, constants in `SCREAMING_SNAKE_CASE`. Keep CLI and script names descriptive and kebab-cased, matching existing files such as `tun2proxy-bin` and `udpgw-server`. Run `clippy` before opening a PR because CI denies warnings.

## Testing Guidelines
Prefer `cargo build --release` plus targeted local validation before full integration runs. The Python suite uses `unittest` with dynamic test names like `test_ipv4_dnsvirtual_proxySOCKS5_PROXY`. Add new coverage near the affected transport or DNS mode. Call out any test that needs root, network access, or external proxy credentials.

## Commit & Pull Request Guidelines
Recent history favors short, imperative subjects such as `update deps`, `Bump version 0.7.20`, or `support Android per-app routing scenarios (#245)`. Keep the first line concise, and reference the issue/PR number when relevant. PRs should describe platform impact, changed proxy or DNS behavior, test coverage, and any privileged setup reviewers must reproduce. Include logs or screenshots only when the change affects CLI output or platform packaging.
