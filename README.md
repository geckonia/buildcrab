<img src="https://raw.githubusercontent.com/geckonia/buildcrab/main/docs/assets/logo.png"
     align="right" width="130" alt="buildcrab logo">

# buildcrab

Rust build engine replacing obs-build: spin up a minimal container,
add dependencies, build the software, return the artifacts.

obs-build predates VMs and containers; its premise is buried under
pre-container surface (14 isolation backends, 20 recipe formats, 84
distro configs, ~31k lines of Perl/shell). buildcrab will implement only
the premise, as an obs-build worker-engine replacement — not an OBS
backend replacement. Scheduler, signing, and publishing stay
OBS-owned; the engine never sees signing keys.

Target deployment: Helm-deployed OBS services, Kubernetes worker fleet
(one Pod per build: arch node pool, resource limits, no network,
ephemeral storage), the binary running as root inside the Pod with
`RootExecutor` as the deployment executor; the per-step container
executor is a library and test shape only. Local builds run the same
engine under podman/docker via geectl.

Recipe formats are pluggable backends behind a core trait/registry
(no rpm assumptions in core): rpm/spec, flatpak, kiwi, docker/podman,
preinstallimage, and productcompose first for OBS, with deb, Arch
(PKGBUILD), and apk as first-class backend slots. A format/distro is
supported only on a claimed entry; unsupported fails loudly,
never silently.

Full scope — what is to be implemented and what is left behind as crust:
[`docs/design.md`](docs/design.md).
Integration with geectl and OBS:
[`docs/integration.md`](docs/integration.md).

Status, parity axis: rpm on Tumbleweed (openSUSE:Factory) x86_64/aarch64 and Leap 16.0 x86_64 (plain spec shape, plus the modulemd stamp on Factory x86_64; modulemd on the other entries and baselibs generation are not claimed and refuse), arch on Arch Linux (archlinux) x86_64, deb on Debian 13 x86_64 (plain control/native, control-form debian.control/debian.changelog overlay, control-form build.origtar export (gzip and pristine-tar delta), quilt, component, 1.0, clearsigned, build.script, debtransform diff/quilt/archive/zstd, stamped include-binaries quilt rebuild, 3.0 (git), debian.obscpio overlay, and baselibs generation shapes), flatpak against the Freedesktop Platform 24.08 runtime on x86_64 (OBS rpm-closure shape), and apk on Alpine 3.20 (alpine) x86_64 are claimed; every other format/distro/arch refuses fail-closed.
Status, reproducibility axis: no tuple is claimed. Every
claimed entry reports `reproducibility: not-claimed` in engine
info beside its parity claim; `claimed` means hash-exact on a
perturbed-environment rerun with zero normalization. Where
stock suse-build output is not reproducible, buildcrab
diverges to the reproducible behaviour instead of matching
stock, and names the difference in `waived_differences`.

## Development

```sh
cargo test --locked
out="$(mktemp -d)"
cargo run --locked --features gen --bin buildcrab-gen -- "$out"
```

Man pages and completions under `man/` and `completions/` are
generated; regenerate and commit them with any CLI change.

License: Apache-2.0.
