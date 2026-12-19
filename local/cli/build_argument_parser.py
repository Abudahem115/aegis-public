"""Build the complete command-line grammar for the local application."""

import argparse
from functools import partial

from core_engine.parsers import LanguageId
from local.patching.constants import DEFAULT_FUNCTIONAL_TEST_IMAGE
from local.sandbox.constants import DEFAULT_SCAN_IMAGE
from local.sandbox.isolation_mode import IsolationMode

from .aegis_argument_parser import AEGisArgumentParser
from .constants import DEFAULT_DETAIL_LIMIT
from .get_cli_version import get_cli_version
from .parse_detail_limit import parse_detail_limit
from .parse_patch_index import parse_patch_index
from .parse_patch_limit import parse_patch_limit
from .pipeline_stage import PipelineStage
from .render_cli_banner import render_cli_banner
from .rule_policy import RulePolicy
from .run_doctor_command import run_doctor_command
from .run_init_command import run_init_command
from .run_inspect_command import run_inspect_command
from .run_patch_command import run_patch_command
from .run_scan_command import run_scan_command


def build_argument_parser(
    *,
    landing: bool = False,
    use_color: bool = False,
) -> argparse.ArgumentParser:
    """Return either the complete command grammar or the compact landing page."""

    help_formatter = partial(
        argparse.RawDescriptionHelpFormatter,
        max_help_position=32,
    )
    parser = AEGisArgumentParser(
        prog="aegis",
        add_help=False,
        formatter_class=help_formatter,
        description=(
            (f"{render_cli_banner(use_color)}\n\n" if landing else "")
            + "Run deterministic AEGis analysis and reviewed remediation locally.\n"
            "Every result remains bounded by its declared rules and coverage."
        ),
        usage=(
            argparse.SUPPRESS
            if landing
            else ("aegis [-h] [--color {auto,always,never}] [--version] COMMAND ...")
        ),
        epilog=None
        if landing
        else (
            "USER COMMANDS:\n"
            "  init [PROJECT]       Create a versioned aegis.toml without overwriting\n"
            "  scan [PROJECT]       Analyze a project; offers repair when findings exist\n"
            "                       PROJECT may be '.' or an explicit directory path\n"
            "  patch [PROJECT]      Preview security-verified remediation proposals\n"
            "                       Apply also requires Docker tests and explicit HITL\n"
            "  doctor               Verify the local parser runtime and installation\n"
            "\n"
            "SCAN OPTIONS:\n"
            "  --rule-policy reviewed     Closed, reviewed rules only (default)\n"
            "  --rule-policy development  Adds the development rules; CWE-330, 79, 89,\n"
            "                             22, 772 and 125 are found only with it\n"
            "  --fix                Go straight on to repair after the analysis\n"
            "  --exclude DIR        Skip one more directory name (repeatable)\n"
            "  --changed-only       Analyze only uncommitted Git changes\n"
            "  --test-image IMAGE   Local Docker image for repair tests\n"
            "                       (default: python:3.12-slim; never pulled)\n"
            "\n"
            "PATCH OPTIONS:\n"
            "  --apply N            Test, approve and write proposal N\n"
            "  --rule-policy NAME   Same policies as scan\n"
            "\n"
            "REPAIR NEEDS:\n"
            "  1. Docker Desktop: the tests run in Docker; it is started if it is off\n"
            "  2. unittest tests in the project that pass before the repair\n"
            "  3. an interactive terminal and a person who types the approval phrase\n"
            "  Repair strategies exist for CWE-78, 330, 79, 89, 772, 457 and 427.\n"
            "\n"
            "PROJECT SPECIFICATION:\n"
            "  PROJECT              Project directory (default: current directory)\n"
            "  --language <name>    Select an explicit language plugin (current: python)\n"
            "\n"
            "OUTPUT:\n"
            "  --format text        Human-readable report (default)\n"
            "  --format json        Deterministic report for tools and CI\n"
            "  --color <mode>       auto, always, or never (default: auto)\n"
            "\n"
            "EXECUTION:\n"
            "  --isolation process  Bounded local worker process (default)\n"
            "  --isolation container  No-network read-only Docker scan worker\n"
            "\n"
            "EXAMPLES:\n"
            "  aegis scan PROJECT\n"
            "  aegis scan PROJECT --rule-policy development\n"
            "  aegis scan PROJECT --rule-policy development --fix\n"
            "  aegis patch PROJECT --rule-policy development --apply 1\n"
            "  aegis scan PROJECT --format json\n"
            "  aegis doctor\n"
            "\n"
            "MISC:\n"
            "  --version            Show the installed AEGis version and exit\n"
            "  -h, --help           Show this reference and exit\n"
            "\n"
            "Run 'aegis COMMAND --help' for command-specific details."
        ),
    )
    parser.add_argument(
        "-h",
        "--help",
        action="help",
        help=("show this help message and exit" if landing else argparse.SUPPRESS),
    )
    parser.add_argument(
        "--color",
        choices=("auto", "always", "never"),
        default="auto",
        help=(
            "colors (default: auto; honors NO_COLOR)" if landing else argparse.SUPPRESS
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"AEGis {get_cli_version()}",
        help=(
            "show program's version number and exit" if landing else argparse.SUPPRESS
        ),
    )
    if landing:
        return parser

    commands = parser.add_subparsers(
        dest="command",
        metavar="COMMAND",
        help=argparse.SUPPRESS,
    )

    init_parser = commands.add_parser(
        "init",
        prog="aegis init",
        description=(
            "Create the default versioned project configuration without overwriting "
            "an existing aegis.toml."
        ),
        formatter_class=help_formatter,
    )
    init_parser.add_argument(
        "project",
        nargs="?",
        default=".",
        help="project directory (default: current directory)",
    )
    init_parser.add_argument(
        "--format",
        dest="output_format",
        choices=("text", "json"),
        default="text",
        help="report encoding (default: text)",
    )
    init_parser.set_defaults(command_handler=run_init_command)

    scan_parser = commands.add_parser(
        "scan",
        prog="aegis scan",
        description="Analyze a project through validation and project verification.",
        formatter_class=help_formatter,
    )
    scan_parser.add_argument(
        "project",
        nargs="?",
        default=".",
        help="project directory (default: current directory)",
    )
    scan_parser.add_argument(
        "--language",
        choices=[language_id.value for language_id in LanguageId],
        default=None,
        help="override the project/default language plugin",
    )
    scan_parser.add_argument(
        "--no-config",
        action="store_true",
        help="ignore PROJECT/aegis.toml and use closed built-in defaults",
    )
    scan_parser.add_argument(
        "--rule-policy",
        choices=[policy.value for policy in RulePolicy],
        default=RulePolicy.REVIEWED.value,
        help=(
            "which verification policy to run: reviewed is the closed, "
            "digest-locked product policy; development adds the experimental "
            "request-source rule and is never the default "
            "(default: reviewed)"
        ),
    )
    scan_parser.add_argument(
        "--isolation",
        choices=[mode.value for mode in IsolationMode],
        default=IsolationMode.PROCESS.value,
        help=(
            "execution boundary: process or explicit Docker container "
            "(default: process; never silently falls back)"
        ),
    )
    scan_parser.add_argument(
        "--engine-image",
        default=DEFAULT_SCAN_IMAGE,
        metavar="IMAGE",
        help=(
            "preloaded labeled image for --isolation container "
            f"(default: {DEFAULT_SCAN_IMAGE}; never pulled)"
        ),
    )
    scan_parser.add_argument(
        "--signing-key",
        default=None,
        metavar="PATH",
        help=(
            "cosign public key to verify --engine-image before use "
            "(requires --signature; unverified scaffolding, opt-in, no "
            "effect unless both are given)"
        ),
    )
    scan_parser.add_argument(
        "--signature-bundle",
        "--signature",
        dest="signature",
        default=None,
        metavar="PATH",
        help="Sigstore bundle over the image digest (requires --signing-key)",
    )
    scan_parser.add_argument(
        "--allow-unsigned-engine-image",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    scan_parser.add_argument(
        "--format",
        dest="output_format",
        choices=("text", "json"),
        default="text",
        help="report encoding (default: text)",
    )
    scan_parser.add_argument(
        "--exclude",
        action="append",
        metavar="DIR",
        help=(
            "additional directory basename to exclude from discovery "
            "(repeatable; adds to, never replaces, the built-in exclusions)"
        ),
    )
    scan_parser.add_argument(
        "--changed-only",
        action="store_true",
        help=(
            "analyze only files with uncommitted Git working-tree changes "
            "(fails closed if the project is not a Git working tree)"
        ),
    )
    scan_parser.add_argument(
        "--fix",
        action="store_true",
        help=(
            "continue past analysis into repair: propose, re-verify, run "
            "unittests in Docker, ask for the exact approval phrase, then "
            "write; stops at the first step that does not pass "
            "(interactive terminal only)"
        ),
    )
    scan_parser.add_argument(
        "--test-image",
        default=DEFAULT_FUNCTIONAL_TEST_IMAGE,
        metavar="IMAGE",
        help=(
            "preloaded local Docker image for --fix unittests "
            f"(default: {DEFAULT_FUNCTIONAL_TEST_IMAGE}; never pulled)"
        ),
    )
    # Research-only; documented in DEVELOPER_COMMANDS.md, not in user help.
    scan_parser.add_argument(
        "--benchmark-evidence",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    scan_parser.add_argument(
        "--experimental-project-code",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    scan_parser.set_defaults(command_handler=run_scan_command)

    patch_parser = commands.add_parser(
        "patch",
        prog="aegis patch",
        description=(
            "Generate deterministic proposals, apply them to temporary project copies, "
            "and replay the complete pipeline. Preview is the default and never writes."
        ),
        formatter_class=help_formatter,
    )
    patch_parser.add_argument(
        "project",
        nargs="?",
        default=".",
        help="project directory (default: current directory)",
    )
    patch_parser.add_argument(
        "--rule-policy",
        choices=[policy.value for policy in RulePolicy],
        default=RulePolicy.REVIEWED.value,
        help=(
            "which verification policy finds and re-verifies: reviewed is the "
            "closed product policy; development adds the experimental "
            "request-source rule (default: reviewed)"
        ),
    )
    patch_parser.add_argument(
        "--language",
        choices=[language_id.value for language_id in LanguageId],
        default=LanguageId.PYTHON.value,
        help="language plugin to use (current: python)",
    )
    patch_parser.add_argument(
        "--limit",
        type=parse_patch_limit,
        default=20,
        help="maximum findings to evaluate, 1..100 (default: 20)",
    )
    patch_parser.add_argument(
        "--apply",
        dest="apply_index",
        type=parse_patch_index,
        metavar="INDEX",
        help=(
            "test, approve, and atomically apply one security-verified proposal"
        ),
    )
    patch_parser.add_argument(
        "--test-image",
        default=DEFAULT_FUNCTIONAL_TEST_IMAGE,
        metavar="IMAGE",
        help=(
            "preloaded local Docker image for apply-time unittests "
            f"(default: {DEFAULT_FUNCTIONAL_TEST_IMAGE}; never pulled)"
        ),
    )
    patch_parser.add_argument(
        "--format",
        dest="output_format",
        choices=("text", "json"),
        default="text",
        help="report encoding (default: text; JSON is preview-only)",
    )
    patch_parser.set_defaults(command_handler=run_patch_command)

    inspect_parser = commands.add_parser(
        "inspect",
        prog="aegis inspect",
        description="Inspect facts at a selected front-end boundary.",
        formatter_class=help_formatter,
    )
    inspect_parser.add_argument(
        "project",
        nargs="?",
        default=".",
        help="project directory (default: current directory)",
    )
    inspect_parser.add_argument(
        "--stage",
        # PipelineStage.VERIFICATION is a contract value (M18B) that
        # run_project_frontend does not yet implement (wiring is M18C) --
        # excluded here so --stage can never silently mislabel a
        # linking-only result as completed_stage=verification.
        choices=[
            stage.value
            for stage in PipelineStage
            if stage is not PipelineStage.VERIFICATION
        ],
        default=PipelineStage.LINKING.value,
        help="last stage to execute (default: linking)",
    )
    inspect_parser.add_argument(
        "--language",
        choices=[language_id.value for language_id in LanguageId],
        default=LanguageId.PYTHON.value,
        help="language plugin to use (default: python)",
    )
    inspect_parser.add_argument(
        "--limit",
        type=parse_detail_limit,
        default=DEFAULT_DETAIL_LIMIT,
        help="maximum details per category, 0 disables details (default: 20)",
    )
    inspect_parser.add_argument(
        "--isolation",
        choices=[mode.value for mode in IsolationMode],
        default=IsolationMode.PROCESS.value,
        help=(
            "execution boundary: process or explicit Docker container "
            "(default: process; never silently falls back)"
        ),
    )
    inspect_parser.add_argument(
        "--engine-image",
        default=DEFAULT_SCAN_IMAGE,
        metavar="IMAGE",
        help=(
            "preloaded labeled image for --isolation container "
            f"(default: {DEFAULT_SCAN_IMAGE}; never pulled)"
        ),
    )
    inspect_parser.add_argument(
        "--signing-key",
        default=None,
        metavar="PATH",
        help=(
            "cosign public key to verify --engine-image before use "
            "(requires --signature; unverified scaffolding, opt-in, no "
            "effect unless both are given)"
        ),
    )
    inspect_parser.add_argument(
        "--signature-bundle",
        "--signature",
        dest="signature",
        default=None,
        metavar="PATH",
        help="Sigstore bundle over the image digest (requires --signing-key)",
    )
    inspect_parser.add_argument(
        "--allow-unsigned-engine-image",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    inspect_parser.add_argument(
        "--format",
        dest="output_format",
        choices=("text", "json"),
        default="text",
        help="report encoding (default: text)",
    )
    inspect_parser.set_defaults(command_handler=run_inspect_command)

    doctor_parser = commands.add_parser(
        "doctor",
        prog="aegis doctor",
        description="Verify the local parser runtime, ABI, and registry wiring.",
        formatter_class=help_formatter,
    )
    doctor_parser.add_argument(
        "--isolation",
        choices=[mode.value for mode in IsolationMode],
        default=IsolationMode.PROCESS.value,
        help=(
            "execution boundary: process or explicit Docker container "
            "(default: process; never silently falls back)"
        ),
    )
    doctor_parser.add_argument(
        "--engine-image",
        default=DEFAULT_SCAN_IMAGE,
        metavar="IMAGE",
        help=(
            "preloaded labeled image for --isolation container "
            f"(default: {DEFAULT_SCAN_IMAGE}; never pulled)"
        ),
    )
    doctor_parser.add_argument(
        "--signing-key",
        default=None,
        metavar="PATH",
        help=(
            "cosign public key to verify --engine-image before use "
            "(requires --signature; unverified scaffolding, opt-in, no "
            "effect unless both are given)"
        ),
    )
    doctor_parser.add_argument(
        "--signature-bundle",
        "--signature",
        dest="signature",
        default=None,
        metavar="PATH",
        help="Sigstore bundle over the image digest (requires --signing-key)",
    )
    doctor_parser.add_argument(
        "--allow-unsigned-engine-image",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    doctor_parser.add_argument(
        "--format",
        dest="output_format",
        choices=("text", "json"),
        default="text",
        help="report encoding (default: text)",
    )
    doctor_parser.set_defaults(command_handler=run_doctor_command)
    return parser
