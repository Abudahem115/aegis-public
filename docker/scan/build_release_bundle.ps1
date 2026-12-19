[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^python:3\.12-slim@sha256:[0-9a-f]{64}$')]
    [string]$PythonBaseImage,

    [Parameter(Mandatory = $true)]
    [string]$PrivateKeyPath,

    [Parameter(Mandatory = $true)]
    [string]$PublicKeyPath,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9a-f]{40}$')]
    [string]$SourceCommit,

    [string]$CosignExecutable = 'cosign',
    [string]$PythonExecutable = 'python',
    [string]$ImageTag = 'aegis-scan-engine:0.4.1',
    [string]$OutputDirectory = 'build/aegis-scan-engine-0.4.1-release'
)

$ErrorActionPreference = 'Stop'
foreach ($variableName in @(
    'DOCKER_CERT_PATH',
    'DOCKER_CONTEXT',
    'DOCKER_HOST',
    'DOCKER_TLS_VERIFY'
)) {
    Remove-Item -LiteralPath "Env:$variableName" -ErrorAction SilentlyContinue
}
$dockerEndpointJson = & docker context inspect --format '{{json .Endpoints.docker.Host}}'
if ($LASTEXITCODE -ne 0) { throw 'Docker endpoint discovery failed.' }
$dockerEndpoint = $dockerEndpointJson | ConvertFrom-Json
if (
    $dockerEndpoint -isnot [string] -or
    -not (
        $dockerEndpoint.StartsWith('npipe://') -or
        $dockerEndpoint.StartsWith('unix://')
    )
) {
    throw 'AEGis release builds require a local Docker socket.'
}
$repositoryRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
$privateKey = (Resolve-Path -LiteralPath $PrivateKeyPath).Path
$publicKey = (Resolve-Path -LiteralPath $PublicKeyPath).Path
$observedCommit = (& git -C $repositoryRoot rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $observedCommit -ne $SourceCommit) {
    throw "Release source commit differs: expected $SourceCommit, observed $observedCommit."
}
$imageSourceStatus = @(
    & git -C $repositoryRoot status --porcelain=v1 --untracked-files=all -- `
        requirements/runtime.lock core_engine local
)
if ($LASTEXITCODE -ne 0) { throw 'Release source status discovery failed.' }
if ($imageSourceStatus.Count -ne 0) {
    throw 'Release image sources must be byte-clean at the declared commit.'
}
# A relative -OutputDirectory resolves under the repository root and must stay
# there, so a typo cannot scatter a ~300MB tarball across the filesystem. An
# absolute path is accepted as a deliberate choice, because the bundle carries
# a copy of cosign.pub and an operator may require that no key material --
# public included -- is written anywhere inside the repository tree, even
# under a gitignored directory.
if ([System.IO.Path]::IsPathRooted($OutputDirectory)) {
    $outputPath = [System.IO.Path]::GetFullPath($OutputDirectory)
} else {
    $outputPath = [System.IO.Path]::GetFullPath((Join-Path $repositoryRoot $OutputDirectory))
    if (-not $outputPath.StartsWith($repositoryRoot + [System.IO.Path]::DirectorySeparatorChar)) {
        throw 'A relative release output must stay below the repository root.'
    }
}
if (Test-Path -LiteralPath $outputPath) {
    throw "Release output already exists and will not be overwritten: $outputPath"
}
$privateKeyDirectory = [System.IO.Path]::GetDirectoryName($privateKey)
if ($outputPath.StartsWith($privateKeyDirectory + [System.IO.Path]::DirectorySeparatorChar) -or
    $outputPath -eq $privateKeyDirectory) {
    throw 'Release output must not be written into the private-key directory.'
}

$versionJson = & $CosignExecutable version --json
if ($LASTEXITCODE -ne 0) { throw 'Cosign version discovery failed.' }
$cosignVersion = $versionJson | ConvertFrom-Json
$rawVersion = [string]$cosignVersion.gitVersion
if ($rawVersion -notmatch '^v?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$') {
    throw "Unsupported Cosign version format: $rawVersion"
}
$qualifiedVersion = [version]::new([int]$Matches[1], [int]$Matches[2], [int]$Matches[3])
if ($qualifiedVersion -lt [version]'3.1.3' -or $qualifiedVersion.Major -ne 3) {
    throw "Cosign must be >= 3.1.3 and < 4.0.0; received $qualifiedVersion."
}

$identityCode = @'
import json
import sys
sys.path.insert(0, sys.argv[1])
from benchmark.engine_content_hash import engine_content_hash
from local.cli.cli_rule_policy_lock import (
    CLI_REVIEWED_RULE_REGISTRY_ID,
    CLI_RULE_POLICY_CONFIG_ID,
    CLI_RULE_POLICY_VERSION,
)
digest, count = engine_content_hash(sys.argv[1])
print(json.dumps({
    "engine_content_sha256": digest,
    "engine_file_count": count,
    "policy_version": CLI_RULE_POLICY_VERSION,
    "policy_registry_id": CLI_REVIEWED_RULE_REGISTRY_ID,
    "policy_config_id": CLI_RULE_POLICY_CONFIG_ID,
}, sort_keys=True))
'@
$sourceIdentityJson = & $PythonExecutable -c $identityCode $repositoryRoot
if ($LASTEXITCODE -ne 0) { throw 'Release source identity computation failed.' }
$sourceIdentity = $sourceIdentityJson | ConvertFrom-Json

& docker build `
    --file (Join-Path $repositoryRoot 'docker\scan\Dockerfile') `
    --build-arg "PYTHON_BASE_IMAGE=$PythonBaseImage" `
    --build-arg 'AEGIS_VERSION=0.4.1' `
    --build-arg 'AEGIS_SCAN_PROTOCOL=aegis.frontend-worker/2.0.0' `
    --build-arg 'AEGIS_SCAN_PROTOCOL_MAX=aegis.frontend-worker/3.0.0' `
    --tag $ImageTag `
    $repositoryRoot
if ($LASTEXITCODE -ne 0) { throw 'Docker scan-engine build failed.' }

$imageId = (& docker image inspect $ImageTag --format '{{.Id}}').Trim()
if ($LASTEXITCODE -ne 0 -or $imageId -notmatch '^sha256:[0-9a-f]{64}$') {
    throw 'The built scan image omitted a canonical immutable image ID.'
}

$extractionRoot = Join-Path `
    ([System.IO.Path]::GetTempPath()) `
    ("aegis-release-source-" + [guid]::NewGuid().ToString('N'))
$extractedSource = Join-Path $extractionRoot 'image-source'
$containerId = $null
try {
    New-Item -ItemType Directory -Path $extractedSource | Out-Null
    $containerId = (& docker container create --entrypoint /bin/true $imageId).Trim()
    if ($LASTEXITCODE -ne 0 -or $containerId -notmatch '^[0-9a-f]{64}$') {
        throw 'Temporary source-verification container creation failed.'
    }
    & docker container cp "$($containerId):/opt/aegis/." $extractedSource
    if ($LASTEXITCODE -ne 0) { throw 'Image source extraction failed.' }
    $imageIdentityJson = & $PythonExecutable -c $identityCode $extractedSource
    if ($LASTEXITCODE -ne 0) { throw 'Image source identity computation failed.' }
    $imageIdentity = $imageIdentityJson | ConvertFrom-Json
    if (
        $imageIdentity.engine_content_sha256 -ne $sourceIdentity.engine_content_sha256 -or
        [int]$imageIdentity.engine_file_count -ne [int]$sourceIdentity.engine_file_count
    ) {
        throw 'Built image content differs from the declared source commit.'
    }
    # The aggregate identity is the durable provenance pin, but release
    # acceptance also compares every copied file directly.  This catches a
    # missing, extra, renamed or byte-different file before any signature is
    # produced and makes the source-comparison claim literal rather than an
    # inference from one aggregate digest.
    $sourceFiles = @{}
    foreach ($top in @('core_engine', 'local')) {
        foreach ($file in Get-ChildItem -LiteralPath (Join-Path $repositoryRoot $top) -Recurse -File) {
            if ($file.Extension -eq '.pyc' -or $file.FullName -match '[\\/]__pycache__[\\/]') {
                continue
            }
            $relative = [System.IO.Path]::GetRelativePath($repositoryRoot, $file.FullName).Replace('\', '/')
            $sourceFiles[$relative] = $file.FullName
        }
    }
    $runtimeLock = Join-Path $repositoryRoot 'requirements\runtime.lock'
    $sourceFiles['requirements/runtime.lock'] = $runtimeLock
    $imageFiles = @{}
    foreach ($file in Get-ChildItem -LiteralPath $extractedSource -Recurse -File) {
        if ($file.Extension -eq '.pyc' -or $file.FullName -match '[\\/]__pycache__[\\/]') {
            continue
        }
        $relative = [System.IO.Path]::GetRelativePath($extractedSource, $file.FullName).Replace('\', '/')
        $imageFiles[$relative] = $file.FullName
    }
    $pathDifference = @(Compare-Object @($sourceFiles.Keys | Sort-Object) @($imageFiles.Keys | Sort-Object))
    if ($pathDifference.Count -ne 0) {
        throw 'Built image file inventory differs from the declared source commit.'
    }
    foreach ($relative in @($sourceFiles.Keys | Sort-Object)) {
        $sourceBytes = [System.IO.File]::ReadAllBytes($sourceFiles[$relative])
        $imageBytes = [System.IO.File]::ReadAllBytes($imageFiles[$relative])
        if (
            $sourceBytes.Length -ne $imageBytes.Length -or
            [System.Convert]::ToBase64String($sourceBytes) -cne
                [System.Convert]::ToBase64String($imageBytes)
        ) {
            throw "Built image file differs byte-for-byte: $relative"
        }
    }
}
finally {
    if ($null -ne $containerId) {
        & docker container rm $containerId | Out-Null
    }
    Remove-Item -LiteralPath $extractionRoot -Recurse -Force -ErrorAction SilentlyContinue
}

New-Item -ItemType Directory -Path $outputPath | Out-Null
$digestPath = Join-Path $outputPath 'engine-image.digest.txt'
$bundlePath = Join-Path $outputPath 'engine-image.sigstore.json'
$releasePublicKey = Join-Path $outputPath 'cosign.pub'
$imageArchive = Join-Path $outputPath 'aegis-scan-engine-0.4.1.tar'
$provenancePath = Join-Path $outputPath 'release-provenance.json'
$offlineSigningConfig = Join-Path $outputPath '.offline-signing-config.json'
[System.IO.File]::WriteAllText(
    $digestPath,
    $imageId,
    [System.Text.UTF8Encoding]::new($false)
)
Copy-Item -LiteralPath $publicKey -Destination $releasePublicKey
$dockerServerVersion = (& docker version --format '{{.Server.Version}}').Trim()
if ($LASTEXITCODE -ne 0) { throw 'Docker server version discovery failed.' }
$provenance = [ordered]@{
    schema_version = 'aegis.release-provenance/1.0.0'
    source_commit = $SourceCommit
    engine_content_sha256 = [string]$sourceIdentity.engine_content_sha256
    engine_file_count = [int]$sourceIdentity.engine_file_count
    image_id = $imageId
    image_tag = $ImageTag
    base_image = $PythonBaseImage
    aegis_version = '0.4.1'
    worker_protocol = 'aegis.frontend-worker/2.0.0'
    worker_protocol_max = 'aegis.frontend-worker/3.0.0'
    policy_version = [string]$sourceIdentity.policy_version
    policy_registry_id = [string]$sourceIdentity.policy_registry_id
    policy_config_id = [string]$sourceIdentity.policy_config_id
    cosign_version = $qualifiedVersion.ToString()
    docker_server_version = $dockerServerVersion
    source_comparison = 'exact path inventory and byte-for-byte file equality; matching engine content hash and file count'
}
[System.IO.File]::WriteAllText(
    $provenancePath,
    (($provenance | ConvertTo-Json -Depth 4) + "`n"),
    [System.Text.UTF8Encoding]::new($false)
)

& docker image save --output $imageArchive $ImageTag
if ($LASTEXITCODE -ne 0) { throw 'Docker image export failed.' }
try {
    & $CosignExecutable signing-config create --out $offlineSigningConfig
    if ($LASTEXITCODE -ne 0) { throw 'Cosign offline signing-config creation failed.' }
    & $CosignExecutable sign-blob `
        --yes `
        --signing-config $offlineSigningConfig `
        --key $privateKey `
        --bundle $bundlePath `
        $digestPath
    if ($LASTEXITCODE -ne 0) { throw 'Cosign image-digest signing failed.' }
    & $CosignExecutable verify-blob `
        --key $releasePublicKey `
        --bundle $bundlePath `
        --insecure-ignore-tlog `
        $digestPath
    if ($LASTEXITCODE -ne 0) { throw 'Cosign release self-verification failed.' }
}
finally {
    Remove-Item -LiteralPath $offlineSigningConfig -Force -ErrorAction SilentlyContinue
}

$artifactNames = @(
    'aegis-scan-engine-0.4.1.tar',
    'cosign.pub',
    'engine-image.digest.txt',
    'engine-image.sigstore.json',
    'release-provenance.json'
)
$checksumLines = foreach ($name in $artifactNames) {
    $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $outputPath $name)).Hash.ToLowerInvariant()
    "$hash  $name"
}
[System.IO.File]::WriteAllLines(
    (Join-Path $outputPath 'SHA256SUMS'),
    $checksumLines,
    [System.Text.UTF8Encoding]::new($false)
)
$publicKeySha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $releasePublicKey).Hash.ToLowerInvariant()
Write-Output "Release bundle created: $outputPath"
Write-Output "Image ID: $imageId"
Write-Output "Publish this public-key SHA-256 through an independent trusted channel: $publicKeySha256"
