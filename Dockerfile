# syntax=docker/dockerfile:1
#
# One image, both deployment binaries: buildcrab (the engine
# a worker Pod runs as root) and buildcrab-scheduler (the
# service that dispatches assignments and, for pool fleets,
# creates one Kubernetes Job per build).
#
# openSUSE bases in both stages. The compiler is not the
# distro rust package, whose version rolls with the
# snapshot: rustup installs the exact RUST_VERSION pin,
# matching the workspace rust-version. Bump both together.
# The Tumbleweed base floats on latest (rolling distro).

FROM registry.opensuse.org/opensuse/tumbleweed:latest AS build
ARG RUST_VERSION=1.100.1
# gcc and cmake for aws-lc-sys (the rustls crypto provider
# compiles C from source), rustup for the pinned toolchain.
RUN zypper --non-interactive refresh && \
    zypper --non-interactive install --no-recommends \
        gcc cmake make rustup && \
    zypper clean --all && \
    rustup toolchain install "${RUST_VERSION}" --profile minimal && \
    rustup default "${RUST_VERSION}" && \
    [ "$(rustc --version | cut -d" " -f2)" = "${RUST_VERSION}" ]
ENV PATH=/root/.cargo/bin:$PATH
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
RUN --mount=type=cache,target=/root/.cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked \
        --bin buildcrab --bin buildcrab-scheduler && \
    cp target/release/buildcrab target/release/buildcrab-scheduler /usr/local/bin/

# Runtime: Tumbleweed with the tools the engine shells out
# to inside the worker Pod (rpm/rpmbuild for the rpm
# backend, tar and the compressors for root preparation and
# artifact handling, coreutils and procps for step
# management). The scheduler alone needs none of them; one
# image serves both roles so a pool's image and the
# scheduler's image cannot drift apart.
FROM registry.opensuse.org/opensuse/tumbleweed:latest
ARG VERSION=dev
LABEL org.opencontainers.image.title="buildcrab" \
      org.opencontainers.image.url="https://github.com/geckonia/buildcrab" \
      org.opencontainers.image.vendor="geckonia" \
      org.opencontainers.image.source="https://github.com/geckonia/buildcrab" \
      org.opencontainers.image.description="Rust build engine replacing obs-build, with its scheduler service" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}"
RUN zypper --non-interactive refresh && \
    zypper --non-interactive install --no-recommends \
        rpm rpm-build tar gzip xz zstd bzip2 \
        coreutils bash procps util-linux ca-certificates && \
    zypper clean --all
COPY --from=build /usr/local/bin/buildcrab /usr/local/bin/buildcrab
COPY --from=build /usr/local/bin/buildcrab-scheduler /usr/local/bin/buildcrab-scheduler
# Both binaries must answer before the image ships: a
# missing runtime library fails the build, not the Pod.
RUN buildcrab-scheduler --version && \
    buildcrab-scheduler --help >/dev/null && \
    command -v rpmbuild tar >/dev/null
# The scheduler service is the default process; a worker
# Pod overrides the command with the worker mode. The
# scheduler runs unprivileged; the worker Pod sets root
# explicitly because the engine prepares its build root.
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/buildcrab-scheduler"]
CMD ["serve", "--config", "/etc/buildcrab-scheduler/config.json"]
