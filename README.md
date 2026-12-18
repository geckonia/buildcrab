# buildcrab

Rust build engine replacing obs-build: spin up a minimal container,
add dependencies, build the software, return the artifacts.

Design scope: see `docs/design.md` (added in the structure PR).
Nothing is implemented yet; a format/distro is supported only when
its dual-run corpus is clean.

License: Apache-2.0.
