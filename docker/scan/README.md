# AEGis Scan Engine Image

This directory defines the Linux Python 3.12 runtime used by `aegis scan`,
`inspect`, and `doctor` when Container isolation is selected. The controller
mounts the target project read-only at `/workspace`, disables networking, and
executes the inspected immutable image ID rather than the mutable tag.

## Reproducible build contract

Release builds must provide a reviewed digest-pinned base image; the Dockerfile
has no mutable default:

```powershell
docker build `
  --file docker/scan/Dockerfile `
  --build-arg PYTHON_BASE_IMAGE="python:3.12-slim@sha256:<reviewed-digest>" `
  --build-arg AEGIS_VERSION="0.4.1" `
  --build-arg AEGIS_SCAN_PROTOCOL="aegis.frontend-worker/2.0.0" `
  --build-arg AEGIS_SCAN_PROTOCOL_MAX="aegis.frontend-worker/3.0.0" `
  --tag "aegis-scan-engine:0.4.1" `
  .
```

Dependencies come from `requirements/runtime.lock` and are installed with
`pip --require-hashes`. All four build arguments are mandatory; the Dockerfile
fails the build if any is empty.

The image carries two protocol labels. `io.aegis.scan.protocol` is the
*baseline* every image must speak and stays at worker v2, so an older
controller keeps matching it exactly. `io.aegis.scan.protocol.max` is the
*highest* request protocol this image's worker accepts, and is what a newer
controller checks before sending a v3 request such as `--benchmark-evidence`.
An image built before this label existed advertises no maximum, which reads as
baseline-only -- the fail-closed default.

A controller rejects a missing image, non-Linux image, label drift,
mutable-tag race, protocol mismatch, or an unrecognized advertised maximum
before container creation.

## Signed offline release bundle

`build_release_bundle.ps1` builds the image and emits an offline distribution
bundle containing:

- `aegis-scan-engine-0.4.1.tar`;
- the exact Docker `sha256:` image ID;
- a standardized Sigstore bundle over those exact digest bytes;
- a provenance record binding the clean source commit, engine-content hash,
  file count and reviewed policy 4.1.0 identities to the image;
- the public key and `SHA256SUMS` for every artifact.

Before signing, the build refuses dirty image-source paths, extracts
`/opt/aegis` from the built image, and requires the exact relative-path
inventory and every file's bytes to equal the declared source commit's clean
checkout. It also requires the aggregate engine-content hash and file count to
match.

The private signing key is caller-owned, is never copied into the bundle, and
must stay outside the repository. Cosign is restricted to the qualified range
`>=3.1.3,<4.0.0`; v3.1.3 is the first v3 release containing the August 2026
legacy-bundle verification fix. Signing uses an ephemeral Cosign v3 signing
configuration with no Fulcio, Rekor, OIDC, or TSA services, so it remains
offline. Verification deliberately uses the pinned public key and
`--insecure-ignore-tlog` rather than making a network call.
The build command prints the public-key SHA-256. Publish that fingerprint
through an independent trusted channel; `SHA256SUMS` inside the bundle is an
integrity aid, not a trust anchor.

```powershell
.\docker\scan\build_release_bundle.ps1 `
  -PythonBaseImage "python:3.12-slim@sha256:<reviewed-digest>" `
  -SourceCommit "<40-hex-clean-commit>" `
  -PrivateKeyPath C:\secure\aegis-cosign.key `
  -PublicKeyPath C:\secure\aegis-cosign.pub
```

`install_release_bundle.ps1` verifies every checksum, requires the bundled
public key to match the independently obtained fingerprint, and verifies the
Sigstore bundle before importing the archive. It then proves the imported tag
resolves to the signed image ID. It never pulls an image:

```powershell
.\docker\scan\install_release_bundle.ps1 `
  -BundleDirectory C:\releases\aegis-scan-engine-0.4.1-release `
  -TrustedPublicKeySha256 <fingerprint-from-independent-channel>
```

Use the installed bundle with the public CLI:

```powershell
aegis scan . --isolation container `
  --signing-key C:\releases\cosign.pub `
  --signature-bundle C:\releases\engine-image.sigstore.json
```

The CLI requires both signature inputs for Container mode and fails before
container creation when verification is absent or fails. The hidden
`--allow-unsigned-engine-image` switch exists only for local image
qualification and is documented in the private developer command reference.
