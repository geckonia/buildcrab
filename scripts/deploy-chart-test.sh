#!/usr/bin/env bash
# Render proof for deploy/helm/buildcrab-worker: the chart
# lints, the default release is fleet plumbing with no Job,
# an enabled Job carries the worker Pod shape (root,
# capabilities, no token, ephemeral work, arch pool), and
# enabling the Job without argv or an image tag fails
# templating. Fails closed when helm is absent: a skipped
# render proves nothing.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
chart="$repo_root/deploy/helm/buildcrab-worker"

if ! command -v helm >/dev/null 2>&1; then
    echo "deploy-chart-test: helm not found; chart render unproven" >&2
    exit 1
fi

fail() {
    echo "deploy-chart-test: $1" >&2
    exit 1
}

expect() {
    # expect <haystack> <needle> <what>
    case "$1" in
        *"$2"*) ;;
        *) fail "missing $3: $2" ;;
    esac
}

refute() {
    case "$1" in
        *"$2"*) fail "unexpected $3: $2" ;;
        *) ;;
    esac
}

helm lint "$chart" >/dev/null

default_render="$(helm template buildcrab-worker "$chart" --namespace buildcrab-workers)"
expect "$default_render" "kind: ServiceAccount" "service account"
expect "$default_render" "automountServiceAccountToken: false" "token automount off"
expect "$default_render" "kind: NetworkPolicy" "network policy"
expect "$default_render" "app.kubernetes.io/component: buildcrab-worker" "worker pod selector"
refute "$default_render" "kind: Job" "job in default release"
refute "$default_render" "kind: ResourceQuota" "quota in default release"

job_render="$(helm template buildcrab-worker "$chart" --namespace buildcrab-workers \
    --set job.enabled=true \
    --set image.tag=0.1.0 \
    --set-json 'job.args=["run","/work/request.json","/work/verdict.json"]' \
    --set 'job.nodeSelector.kubernetes\.io/arch=amd64' \
    --set quota.enabled=true \
    --set quota.hard.pods=20)"
expect "$job_render" "kind: Job" "build job"
expect "$job_render" "kind: ResourceQuota" "resource quota"
expect "$job_render" "backoffLimit: 0" "no build retry"
expect "$job_render" "restartPolicy: Never" "restart policy"
expect "$job_render" "runAsUser: 0" "root engine"
expect "$job_render" "privileged: false" "not privileged mode"
expect "$job_render" "readOnlyRootFilesystem: true" "read-only image rootfs"
expect "$job_render" "- SYS_ADMIN" "mount capability"
expect "$job_render" "- SYS_CHROOT" "chroot capability"
expect "$job_render" "- SETUID" "identity drop capability"
expect "$job_render" "kubernetes.io/arch: amd64" "arch node pool"
expect "$job_render" "sizeLimit: 40Gi" "ephemeral work size"
expect "$job_render" "ephemeral-storage: 40Gi" "ephemeral storage limit"
expect "$job_render" "image: ghcr.io/geckonia/buildcrab-worker:0.1.0" "worker image"

if helm template buildcrab-worker "$chart" \
    --set job.enabled=true --set image.tag=0.1.0 >/dev/null 2>&1; then
    fail "job without args rendered"
fi
if helm template buildcrab-worker "$chart" \
    --set job.enabled=true \
    --set-json 'job.args=["run","/work/request.json","/work/verdict.json"]' \
    >/dev/null 2>&1; then
    fail "job without image tag rendered"
fi

echo "deploy-chart-test: ok"
