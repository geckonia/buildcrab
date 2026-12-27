# Deployment: Kubernetes worker fleet

Target deployment is Helm-deployed OBS services with a
Kubernetes worker fleet: one Pod per build, arch node pools,
resource limits, no network, ephemeral storage, the binary
running as root inside the Pod with `RootExecutor` as the
deployment executor. This directory ships the worker-fleet
half of that shape:

- `Containerfile.worker` — the rpm worker image.
- `helm/buildcrab-worker/` — the Helm chart: fleet plumbing
  plus the per-build Job template.

OBS services (API, scheduler, signer, publisher), dispatch,
and source/binary transport stay OBS-owned; no chart for
them lives here. Signing keys never enter the worker Pod.

## Worker image

```sh
podman build -f deploy/Containerfile.worker -t buildcrab-worker:<tag> .
```

Bases are the smallest openSUSE images that fit each stage:
Tumbleweed builds the binary and assembles the runtime
rootfs, the shipped image is BCI Micro with that rootfs
copied in. The image carries the binary plus the host-side
tools the rpm backend invokes outside the prepared root
(`rpm --root` install steps, archive extraction). Recipe
tools such as `rpmbuild` live inside the prepared root,
installed from the resolved dependency set. Other backends
invoke their own host install tools and need an image
carrying them; the chart takes the image per deployment.

No published worker image is claimed. Build the image, push
it to a registry the cluster can pull, and set
`image.repository` / `image.tag` in the chart values.

## Chart

```sh
helm install buildcrab-worker deploy/helm/buildcrab-worker \
  --namespace buildcrab-workers --create-namespace
```

A release installs fleet plumbing only:

- a service account with no token automount and no RBAC —
  the engine makes no Kubernetes API calls;
- a deny-all `NetworkPolicy` for Pods labelled
  `app.kubernetes.io/component=buildcrab-worker` — builds
  run with no network, and dependency solving, fetching,
  and source transport are caller-side before the Pod
  starts;
- an optional `ResourceQuota` (`quota.enabled`), off by
  default because capacity is a deployment decision.

Builds are one Job per build. The dispatcher creates each
Job from the template shape in
`helm/buildcrab-worker/templates/job.yaml`, setting a
unique name, the engine argv (`job.args`: the JSON
`run <request.json> <verdict.json>` surface or the
OBS-compat argv), the arch node pool (`job.nodeSelector`,
plus `job.tolerations` for tainted pools), per-build
resource limits, and volumes carrying sources, dependencies,
and the request. The Pod mounts an ephemeral `work`
emptyDir (build root, request, verdict) and a `tmp`
emptyDir; the image root filesystem is read-only.
`backoffLimit` is 0: a failed build is a verdict for the
caller to read, not a retry. Caller-mounted volumes are
part of the trust boundary: mount only the sources,
dependencies, and request for the one build, never host
paths or cluster credentials.

Rendering one Job from a release is the template proof and
a manual one-off path:

```sh
helm template buildcrab-worker deploy/helm/buildcrab-worker \
  --set job.enabled=true \
  --set image.tag=<worker image tag> \
  --set-json 'job.args=["run","/work/request.json","/work/verdict.json"]' \
  --set job.nodeSelector."kubernetes\.io/arch"=amd64
```

Enabling the Job without `job.args` or an image tag fails
templating, naming the missing value.

## Pod security shape

The binary runs as root inside the Pod. `RootExecutor`
mounts proc/sys/dev into the build root, chroots build
steps, chowns handed-over trees, and drops to the build
user per step; the flatpak backend additionally creates
user namespaces for bubblewrap. The Job template therefore
grants `SYS_ADMIN`, `SYS_CHROOT`, `SETUID`, `SETGID`,
`CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `MKNOD`, and `KILL`
(dropping `ALL` first, never `privileged: true`), allows
privilege escalation for identity transitions, and runs
with an `Unconfined` seccomp profile
(`security.seccompProfileType`; set `RuntimeDefault` only
for a fleet that proves its backends under it).

The namespace is the isolation boundary: a dedicated
namespace labelled for the privileged Pod Security
Standard, the deny-all network policy, no service-account
token, no host namespaces, resource and ephemeral-storage
limits on every build Pod, and ephemeral storage that dies
with the Pod.
