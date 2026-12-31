#!/usr/bin/env bash

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")"/../../.. && pwd)"
# shellcheck source=../../../scripts/ci/lib.sh
source "$ROOT/scripts/ci/lib.sh"

set -euo pipefail

upload_db_dump() {
    if is_in_PR_context; then
        info "Skipping upload, as this is a PR"
        return 0
    fi

    info "Starting DB dump upload"

    gcloud storage cp /tmp/postgres/pg-definitions.sql.gz gs://stackrox-scanner-ci-vuln-dump/
}

upload_db_dump "$*"
