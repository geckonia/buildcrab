<img src="https://raw.githubusercontent.com/geckonia/buildcrab/main/docs/assets/logo.png"
     align="right" width="130" alt="buildcrab logo">

# buildcrab

Rust build engine replacing obs-build: spin up a minimal container,
add dependencies, build the software, return the artifacts.

obs-build predates VMs and containers; its premise is buried under
pre-container surface (14 isolation backends, 20 recipe formats, 84
distro configs, ~31k lines of Perl/shell). buildcrab will implement only
the premise, as an obs-build worker-engine replacement — not an OBS
backend replacement. The engine does not schedule, sign, or
publish; the scheduler and publisher implementation is
`buildcrab-scheduler` and signing stays with the signer, so the
engine never sees signing keys.

Target deployment: Helm-deployed OBS services, Kubernetes worker fleet
(one Pod per build: arch node pool, resource limits, no network,
ephemeral storage), the binary running as root inside the Pod with
`RootExecutor` as the deployment executor; the per-step container
executor is a library and test shape only. Local builds run the same
engine under podman/docker via geectl. The scheduler service binary,
the container image carrying both binaries, and the Helm chart for
the scheduler and worker fleet ship in this repo:
[`docs/deployment.md`](docs/deployment.md).

Recipe formats are pluggable backends behind a core trait/registry
(no rpm assumptions in core): rpm/spec, flatpak, kiwi, docker/podman,
preinstallimage, and productcompose first for OBS, with deb, Arch
(PKGBUILD), and apk as first-class backend slots. A format/distro is
attempted wherever the backend models the semantics.
Unmodelled semantics fail loudly, never silently.

Full scope — what is to be implemented and what is left behind as crust:
[`docs/design.md`](docs/design.md).
Integration with geectl and OBS:
[`docs/integration.md`](docs/integration.md).

Engine info reports each backend's parity record
machine-readably. Reproducibility is the intended
invariant on every tuple: identical declared inputs
produce hash-exact artifacts, with ambient inputs faked
or scrubbed; where a backend tool still writes unpinned
internal bytes, that shape is a gap to fix, not a bound
(see `docs/reproducible-builds.md`). Where
stock suse-build output is not reproducible, buildcrab
diverges to the reproducible behaviour instead of matching
stock, and names the difference in `waived_differences`.

## Development

The full local gate (the same commands CI runs):

```sh
cargo fmt --check
cargo clippy --all-targets --features gen,dev-validate,e2e-live -- -D warnings
cargo clippy -p buildcrab-scheduler --target x86_64-pc-windows-msvc --all-targets --locked -- -D warnings
cargo test --locked
cargo test --locked --features gen --bin buildcrab-gen
cargo test --locked --features dev-validate --bin dev-validate
cargo test --locked --features e2e-live --bin e2e-live
cargo bench --locked --workspace --no-run
```

Man pages and completions under `man/` and `completions/` are
generated; regenerate and commit them with any CLI change, or
CI fails on drift:

```sh
cargo run --locked --features gen --bin buildcrab-gen -- .
```

Completions are generated for bash, zsh, and fish.

License: Apache-2.0.
