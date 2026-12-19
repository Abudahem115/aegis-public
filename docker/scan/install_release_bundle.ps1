[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$BundleDirectory,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9a-fA-F]{64}$')]
    [string]$TrustedPublicKeySha256,

    [string]$CosignExecutable = 'cosign',
    [string]$ImageTag = 'aegis-scan-engine:0.4.1'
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
    throw 'AEGis release installation requires a local Docker socket.'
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
$bundle = (Resolve-Path -LiteralPath $BundleDirectory).Path
$expectedNames = @(
    'aegis-scan-engine-0.4.1.tar',
    'cosign.pub',
    'engine-image.digest.txt',
    'engine-image.sigstore.json',
    'release-provenance.json'
)
$checksumPath = Join-Path $bundle 'SHA256SUMS'
$checksumDocument = Get-Content -LiteralPath $checksumPath
if ($checksumDocument.Count -ne $expectedNames.Count) {
    throw 'Release checksum manifest has an unexpected entry count.'
}
foreach ($name in $expectedNames) {
    $line = $checksumDocument | Where-Object { $_ -match "^[0-9a-f]{64}  $([regex]::Escape($name))$" }
    if (@($line).Count -ne 1) { throw "Missing exact checksum entry: $name" }
    $expectedHash = ([string]$line).Substring(0, 64)
    $actualHash = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $bundle $name)).Hash.ToLowerInvariant()
    if ($actualHash -ne $expectedHash) { throw "Release checksum mismatch: $name" }
}

$releasePublicKey = Join-Path $bundle 'cosign.pub'
$actualPublicKeySha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $releasePublicKey).Hash.ToLowerInvariant()
if ($actualPublicKeySha256 -ne $TrustedPublicKeySha256.ToLowerInvariant()) {
    throw 'Release public key does not match the independently trusted SHA-256 pin.'
}

$digestPath = Join-Path $bundle 'engine-image.digest.txt'
$expectedImageId = [System.IO.File]::ReadAllText($digestPath)
if ($expectedImageId -notmatch '^sha256:[0-9a-f]{64}$') {
    throw 'Release image digest is malformed.'
}
$provenance = Get-Content -Raw -LiteralPath (Join-Path $bundle 'release-provenance.json') `
    | ConvertFrom-Json
if (
    $provenance.schema_version -ne 'aegis.release-provenance/1.0.0' -or
    $provenance.image_id -ne $expectedImageId -or
    $provenance.image_tag -ne $ImageTag
) {
    throw 'Release provenance does not match the signed image identity.'
}
& $CosignExecutable verify-blob `
    --key $releasePublicKey `
    --bundle (Join-Path $bundle 'engine-image.sigstore.json') `
    --insecure-ignore-tlog `
    $digestPath
if ($LASTEXITCODE -ne 0) { throw 'Release signature verification failed.' }

& docker image load --input (Join-Path $bundle 'aegis-scan-engine-0.4.1.tar')
if ($LASTEXITCODE -ne 0) { throw 'Docker image import failed.' }
$loadedImageId = (& docker image inspect $ImageTag --format '{{.Id}}').Trim()
if ($LASTEXITCODE -ne 0 -or $loadedImageId -ne $expectedImageId) {
    throw 'Imported image identity differs from the signed release digest.'
}
Write-Output "Verified image installed: $ImageTag ($loadedImageId)"
