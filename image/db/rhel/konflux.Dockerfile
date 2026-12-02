FROM registry.redhat.io/rhel8/postgresql-15:latest@sha256:818a49cc430c493bdcfb22b25b494b02f8d1abe7eb5f04f65b69dfd50b5cc089 AS scanner-db-common

ARG SCANNER_TAG
RUN if [[ "$SCANNER_TAG" == "" ]]; then >&2 echo "error: required SCANNER_TAG arg is unset"; exit 6; fi

LABEL \
    com.redhat.license_terms="https://www.redhat.com/agreements" \
    description="Scanner Database Image for Red Hat Advanced Cluster Security for Kubernetes" \
    io.k8s.description="Scanner Database Image for Red Hat Advanced Cluster Security for Kubernetes" \
    io.openshift.tags="rhacs,scanner-db,stackrox" \
    maintainer="Red Hat, Inc." \
    # Custom Snapshot creation in `operator-bundle-pipeline` depends on source-location label to be set correctly.
    source-location="https://github.com/stackrox/scanner" \
    summary="Scanner DB for Red Hat Advanced Cluster Security for Kubernetes" \
    url="https://catalog.redhat.com/software/container-stacks/detail/60eefc88ee05ae7c5b8f041c" \
    # We must set version label to prevent inheriting value set in the base stage.
    version="${SCANNER_TAG}" \
    # Release label is required by EC although has no practical semantics.
    # We also set it to not inherit one from a base stage in case it's RHEL or UBI.
    release="1"

USER root

COPY image/db/pg_hba.conf \
     image/db/postgresql.conf \
     /etc/

COPY image/db/rhel/scripts/docker-entrypoint.sh \
     /usr/local/bin/

COPY LICENSE /licenses/LICENSE

# The prefetched AppStream repository contains the locked PostgreSQL 15 RPMs.
RUN dnf -y --disablerepo='*' \
        --enablerepo='rhel-8-for-*-baseos-rpms,rhel-8-for-*-appstream-rpms' \
        --setopt='rhel-8-for-*-appstream-rpms.module_hotfixes=true' \
        upgrade emacs-filesystem json-glib krb5-libs 'postgresql*' sqlite-libs && \
    test "$(rpm -q --qf '%{VERSION}' postgresql-server | cut -d. -f2)" -ge 20 && \
    localedef -f UTF-8 -i en_US en_US.UTF-8 && \
    mkdir -p /var/lib/postgresql && \
    groupmod -g 70 postgres && \
    usermod -u 70 postgres -d /var/lib/postgresql && \
    chown -R postgres:postgres /var/lib/postgresql && \
    chown -R postgres:postgres /var/run/postgresql && \
    dnf clean all && \
    rpm --verbose -e --nodeps $(rpm -qa curl '*rpm*' '*dnf*' '*libsolv*' '*hawkey*' 'yum*') && \
    rm -rf /var/cache/dnf /var/cache/yum && \
    mkdir /docker-entrypoint-initdb.d

ENV PG_MAJOR=15 \
    PGDATA="/var/lib/postgresql/data/pgdata"

ENTRYPOINT ["docker-entrypoint.sh"]

EXPOSE 5432
CMD ["postgres", "-c", "config_file=/etc/postgresql.conf"]

USER 70:70


FROM scanner-db-common AS scanner-db-slim

LABEL \
    com.redhat.component="rhacs-scanner-db-slim-container" \
    io.k8s.display-name="scanner-db-slim" \
    name="advanced-cluster-security/rhacs-scanner-db-slim-rhel8"

ENV ROX_SLIM_MODE="true"


FROM scanner-db-common AS scanner-db

LABEL \
    com.redhat.component="rhacs-scanner-db-container" \
    io.k8s.display-name="scanner-db" \
    name="advanced-cluster-security/rhacs-scanner-db-rhel8"

COPY --chown=0:0 .konflux/scanner-data/blob-pg-definitions.sql.gz \
     /docker-entrypoint-initdb.d/definitions.sql.gz
