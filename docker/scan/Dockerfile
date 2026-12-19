# syntax=docker/dockerfile:1
# check=skip=InvalidDefaultArgInFrom

# Release builds must pass a digest-pinned Linux Python 3.12 image, for example:
# python:3.12-slim@sha256:<reviewed-manifest-digest>
ARG PYTHON_BASE_IMAGE
FROM ${PYTHON_BASE_IMAGE}

ARG AEGIS_VERSION
ARG AEGIS_SCAN_PROTOCOL
# The highest request protocol this image's worker accepts. It stays separate
# from AEGIS_SCAN_PROTOCOL, which remains the baseline every image must speak:
# an older controller keeps matching on the baseline and never learns of a
# capability it cannot use, while a newer one can detect v3 support without
# guessing from the tag. An image built before this label existed simply has
# no maximum, which reads as "baseline only" -- the fail-closed default.
ARG AEGIS_SCAN_PROTOCOL_MAX

RUN test -n "${AEGIS_VERSION}" \
    && test -n "${AEGIS_SCAN_PROTOCOL}" \
    && test -n "${AEGIS_SCAN_PROTOCOL_MAX}"

LABEL io.aegis.version="${AEGIS_VERSION}" \
      io.aegis.scan.protocol="${AEGIS_SCAN_PROTOCOL}" \
      io.aegis.scan.protocol.max="${AEGIS_SCAN_PROTOCOL_MAX}" \
      org.opencontainers.image.title="AEGis scan engine"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONNOUSERSITE=1 \
    PYTHONUNBUFFERED=1

COPY requirements/runtime.lock /opt/aegis/requirements/runtime.lock
RUN python -m pip install \
      --disable-pip-version-check \
      --no-cache-dir \
      --require-hashes \
      -r /opt/aegis/requirements/runtime.lock

COPY core_engine /opt/aegis/core_engine
COPY local /opt/aegis/local

USER 65534:65534
WORKDIR /workspace

# The controller overrides this entry point with the same fixed command and
# executes the inspected image ID, never the mutable tag.
ENTRYPOINT ["python", "-I", "-c", "import sys;sys.path.insert(0,'/opt/aegis');from local.sandbox.run_frontend_worker import run_frontend_worker;raise SystemExit(run_frontend_worker())"]
