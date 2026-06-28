# qgpu

`qgpu` is a small proof-of-concept workspace for Quilt GPU flows.

It contains only two isolated pieces:

- `crates/qgpu`: the device-side binary that inspects the local NVIDIA runtime, attests device state, and prepares trusted GPU execution mounts and environment variables
- `crates/qgpu-receiver`: the server-side receiver library that validates attestation payloads, tracks short-lived connect requests, and stores active bindings

This repo intentionally does not include the rest of the Quilt runtime, API server, scheduler, tenancy stack, or deployment code.

## Workspace Layout

- `crates/qgpu`
- `crates/qgpu-receiver`
- `install.sh`
- `scripts/build-release-manifest.sh`

## Quick Start

Build everything:

```bash
cargo build
```

Run the device binary:

```bash
cargo run -p qgpu -- detect
cargo run -p qgpu -- doctor
```

Run tests:

```bash
cargo test
```

Install the device binary locally:

```bash
./install.sh
```

## Release Artifacts

Use `scripts/build-release-manifest.sh` to build and emit:

- `dist/qgpu-<target>`
- `dist/qgpu-<target>.sha256`
- `dist/manifest.json`

## Scope

`qgpu` owns:

- local NVIDIA inspection
- attestation payload generation
- trusted GPU runtime preparation
- isolated receiver-side validation and binding logic

`qgpu` does not own:

- multi-tenant auth
- database schema management
- container scheduling
- cluster orchestration
- full Quilt API routing

## License

MIT.
