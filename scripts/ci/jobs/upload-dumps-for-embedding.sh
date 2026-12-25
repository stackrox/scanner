#!/usr/bin/env bash

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")"/../../.. && pwd)"
# shellcheck source=../../../scripts/ci/lib.sh
source "$ROOT/scripts/ci/lib.sh"

set -euo pipefail

upload_dumps_for_embedding() {
    if is_in_PR_context; then
        info "In PR context. Skipping..."
        return 0
    fi

    info "Uploading dumps"
    gcloud storage cp /tmp/vuln-dump/nvd-definitions.zip gs://stackrox-scanner-ci-vuln-dump/
    gcloud storage cp /tmp/vuln-dump/k8s-definitions.zip gs://stackrox-scanner-ci-vuln-dump/
    gcloud storage cp /tmp/vuln-dump/istio-definitions.zip gs://stackrox-scanner-ci-vuln-dump/
    gcloud storage cp /tmp/vuln-dump/repo2cpe.zip gs://stackrox-scanner-ci-vuln-dump/
}

upload_dumps_for_embedding "$*"
