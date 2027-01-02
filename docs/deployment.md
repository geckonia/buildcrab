# Deployment

The deployment shape is a Helm-deployed scheduler service
and a Kubernetes worker fleet: one Pod per build, on
architecture node pools, with resource limits, no network,
and ephemeral scratch. The chart is
[`charts/buildcrab`](../charts/buildcrab); the image is
`ghcr.io/geckonia/buildcrab:<release tag>`, published
multi-arch (amd64 and arm64) on release tags. One image
carries both binaries: `buildcrab` (the engine) and
`buildcrab-scheduler` (the service).

## Pieces

| Piece | Shape |
|---|---|
| Scheduler | One Deployment replica (`Recreate` strategy), unprivileged, state file and directory transport on the spool claim. Creates one batch Job per assignment through the Kubernetes API; its Role grants `create`/`get` on Jobs in the release namespace and nothing else. |
| Worker fleet | Architecture pools in chart values. Each pool is a number of worker slots; an assignment becomes one Job whose Pod lands on the pool node selector, runs the pool build command under the worker mode, and reports the outcome through the spool. `backoffLimit: 0`, finished Jobs expire by TTL. |
| Spool | One ReadWriteMany claim mounted at `/spool` in scheduler and worker Pods: `state.json`, `transport/` (assignment and outcome files), `jobs/<job>/` build inputs and verdicts, `published/` publish output. |
| Isolation | Worker Pods: no service-account token automounted, NetworkPolicy denying all ingress and egress, resource requests equal to limits (CPU, memory, ephemeral storage), emptyDir scratch with a size limit, read-only root filesystem, all capabilities dropped except the engine root-preparation set, `RuntimeDefault` seccomp. The engine runs as root in the Pod; that is the deployment executor shape in [`design.md`](design.md). |
| Publish | With a publish candidate configured, a publish decision writes the set and its canonical index under `published/<project>/<repository>/<arch>/` on the spool, idempotently, before the baseline is confirmed. Signing stays with the signer; no key enters the chart, the scheduler, or a worker Pod. |

## Scheduler binary

`buildcrab-scheduler serve --config <file>` runs the
service loop from one JSON config. The file, the jobs
file, and the publish candidate are re-read between steps,
so fleet shape changes and new job ids land without a
restart. State path, transport root, retry policy, and
the kubernetes section are fixed at start; changing them
in a re-read config is refused and the last good config
keeps serving. SIGTERM/SIGINT finish the running step,
persist, and exit.

Two fleet shapes, mutually exclusive:

- `pools` plus `kubernetes`: each assignment creates a
  Job. The Job name is a digest of job, worker, and
  attempt, so re-sending an assignment re-creates the same
  name and an `AlreadyExists` answer is success when the
  standing Job carries the same assignment annotations.
  The API token is re-read per request (projected-token
  rotation), and the server certificate must chain to the
  configured cluster CA bundle.
- `workers` without `kubernetes`: a static fleet of
  external workers reading assignment files from the
  transport root and reporting outcomes there. No API
  access, no Jobs.

`buildcrab-scheduler worker --transport-root <dir>
--worker <slot> [--job <id>] [--attempt <n>] -- <command>`
is the Pod side: it takes the named assignment, runs the
command with `BUILDCRAB_JOB`, `BUILDCRAB_WORKER`, and
`BUILDCRAB_ATTEMPT` in its environment, and reports
succeeded or failed by exit status. A spawn failure or a
termination signal is a failed outcome, reported like any
other failure. Pool commands substitute `{job}`,
`{worker}`, and `{attempt}` in their argv; any other
brace placeholder is refused at config load.

The default pool command is the JSON request convention:
`buildcrab run /spool/jobs/{job}/request.json
/spool/jobs/{job}/verdict.json`. The caller that submits
jobs places each request (and its sources) on the spool;
the scheduler core's job graph carries ids, architectures,
dependencies, and constraints, never build inputs.

## Boundaries

- One scheduler process owns one state file and transport
  root, and one loop serves one build round: recorded
  history is retained whole for exact replay judgement.
- A stuck assignment is the operator's lease-expiry call.
  The Job deadline (`activeDeadlineSeconds`) bounds a
  build; a Job that dies without reporting leaves the
  assignment in flight until it is abandoned through the
  library surface or the round is restarted. Job execution
  must tolerate running more than once per attempt.
- The chart deploys the scheduler and the worker fleet.
  The OBS API, signer, and publisher services are separate
  deployments; this repo ships no binary for them, and the
  engine never sees signing keys.
- `cgroupDelegation` per pool mounts the host cgroup v2
  tree writable so the engine can contain steps in child
  cgroups. It is off by default; without it the executor
  contains steps by process group alone.
- The scheduler NetworkPolicy is opt-in: the API server
  address is cluster-specific, so the shipped policy is
  port-scoped (DNS plus TCP 443). The worker policy is on
  by default and denies everything.
