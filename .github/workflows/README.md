# Workflow index

## Workflows

- [`ci.yml`](ci.yml) selects applicable lanes and reports the aggregate CI gate.
- [`reusable-test.yml`](reusable-test.yml) runs the declared test matrix and reports its cell verdict.
- [`reusable-docs.yml`](reusable-docs.yml) builds Rust API documentation and the Markdown guide and reports its cell verdict.
- [`build.yml`](build.yml) builds and smoke-tests a container, then uploads its saved image bundle.
- [`attempt-guard-fixture.yml`](attempt-guard-fixture.yml) probes first-attempt behavior behind the fixture release environment.
- [`disable-fence-fixture.yml`](disable-fence-fixture.yml) supports the existing workflow-disable timing probe.
- [`oidc-identity-fixture.yml`](oidc-identity-fixture.yml) reports selected non-secret OIDC identity claims in the existing release fixture.

## Selectable lanes

<!-- BEGIN repo-init workflow index -->
| Lane | Workflow and job | Check | Events | Paths | Cells | Command and cwd | Permissions | Inputs and artifacts | Concurrency | Prerequisites | Gate |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| test | .github/workflows/reusable-test.yml / test | test | pull_request, push, workflow_dispatch | src/**, Cargo.toml, Cargo.lock, .github/** | linux, windows | cargo test --locked --all-targets / . | contents: read | Expected cells; one evidence artifact per cell and verdict | PR runs cancel superseded runs | Rust toolchain on Linux and Windows | yes |
| docs | .github/workflows/reusable-docs.yml / docs | docs | pull_request, push, workflow_dispatch | src/**, docs/**, Cargo.toml, Cargo.lock, .github/** | linux | cargo doc --locked --no-deps && rustdoc docs/guide.md -o target/guide / . | contents: read | Same-attempt verdict | PR runs cancel superseded runs | Rust toolchain | yes |
| build | .github/workflows/build.yml / build | build | pull_request, push, workflow_dispatch | src/**, Cargo.toml, Cargo.lock, Dockerfile, .dockerignore, .github/** | linux | docker build, smoke, and save / . | contents: read | Same-attempt verdict | PR runs cancel superseded runs | Docker daemon | yes |
<!-- END repo-init workflow index -->
