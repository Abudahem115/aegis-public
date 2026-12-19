[CmdletBinding()]
param(
    [string]$PythonExecutable = '.\.venv\Scripts\python.exe',
    [switch]$LiveDocker
)

$ErrorActionPreference = 'Stop'
$modules = @(
    'tests.unit.test_capture_git_changes',
    'tests.unit.test_cli.LocalCLITests.test_changed_only_on_a_non_git_project_fails_closed',
    'tests.unit.test_cli.LocalCLITests.test_changed_only_skips_a_broken_committed_untouched_file',
    'tests.unit.test_cli.LocalCLITests.test_project_cannot_shadow_the_trusted_worker_module',
    'tests.unit.test_cli.LocalCLITests.test_second_scan_hits_the_parse_cache',
    'tests.unit.test_create_frontend_worker_request',
    'tests.unit.test_dataclass_cache_payload_round_trip',
    'tests.unit.test_docker_scan_sandbox',
    'tests.unit.test_frontend_worker_protocol_v2',
    'tests.unit.test_image_signature_cli',
    'tests.unit.test_parse_cache_entry',
    'tests.unit.test_parse_frontend_worker_response',
    'tests.unit.test_project_configuration_cli',
    'tests.unit.test_resolve_cosign_executable',
    'tests.unit.test_verify_image_digest_signature'
)
& $PythonExecutable -m unittest @modules -v
if ($LASTEXITCODE -ne 0) { throw 'Layer 5 unit/contract gate failed.' }
if ($LiveDocker) {
    $env:AEGIS_RUN_DOCKER_TESTS = '1'
    $env:AEGIS_RUN_DOCKER_SCAN_TESTS = '1'
    try {
        & $PythonExecutable -m unittest `
            tests.integration.test_docker_scan_sandbox `
            tests.integration.test_docker_functional_patch_gate `
            -v
        if ($LASTEXITCODE -ne 0) { throw 'Layer 5 live Docker gate failed.' }
    }
    finally {
        Remove-Item Env:AEGIS_RUN_DOCKER_TESTS -ErrorAction SilentlyContinue
        Remove-Item Env:AEGIS_RUN_DOCKER_SCAN_TESTS -ErrorAction SilentlyContinue
    }
}
