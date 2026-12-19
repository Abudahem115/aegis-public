"""Mocked Cosign proof for version-gated offline bundle verification."""

import os
import subprocess
import unittest
from pathlib import Path
from typing import Any

from local.docker.image_signature_error import ImageSignatureError
from local.docker.verify_image_digest_signature import (
    verify_image_digest_signature,
)


class _RecordingRunner:
    def __init__(
        self,
        *,
        returncode: int = 0,
        stdout: str = "",
        stderr: str = "",
        raise_error: BaseException | None = None,
        version: str = "v3.1.3",
    ) -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        self.raise_error = raise_error
        self.version = version
        self.calls: list[list[str]] = []
        self.blob_contents_at_call: list[str] = []

    def __call__(self, command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        self.calls.append(list(command))
        if command[1:3] == ["version", "--json"]:
            if self.raise_error is not None:
                raise self.raise_error
            return subprocess.CompletedProcess(
                command, 0, '{"gitVersion":"' + self.version + '"}', ""
            )
        blob_path = command[-1]
        self.blob_contents_at_call.append(Path(blob_path).read_text(encoding="utf-8"))
        if self.raise_error is not None:
            raise self.raise_error
        return subprocess.CompletedProcess(command, self.returncode, self.stdout, self.stderr)


class VerifyImageDigestSignatureTests(unittest.TestCase):
    def test_exit_code_zero_returns_none_and_uses_expected_argv(self) -> None:
        runner = _RecordingRunner(returncode=0)

        result = verify_image_digest_signature(
            "sha256:" + "a" * 64,
            "cosign.pub",
            "image.sig",
            process_runner=runner,
        )

        self.assertIsNone(result)
        self.assertEqual(len(runner.calls), 2)
        call = runner.calls[1]
        self.assertEqual(call[0], "cosign")
        self.assertEqual(call[1], "verify-blob")
        self.assertIn("--key", call)
        self.assertEqual(call[call.index("--key") + 1], "cosign.pub")
        self.assertIn("--bundle", call)
        self.assertEqual(call[call.index("--bundle") + 1], "image.sig")
        self.assertIn("--insecure-ignore-tlog", call)
        self.assertEqual(runner.blob_contents_at_call[0], "sha256:" + "a" * 64)

    def test_nonzero_exit_code_raises_with_bounded_detail(self) -> None:
        runner = _RecordingRunner(
            returncode=1, stderr="Error: signature verification failed"
        )

        with self.assertRaises(ImageSignatureError) as context:
            verify_image_digest_signature(
                "sha256:" + "b" * 64, "cosign.pub", "image.sig", process_runner=runner
            )

        self.assertIn("signature verification failed", context.exception.details)

    def test_process_oserror_is_wrapped(self) -> None:
        runner = _RecordingRunner(raise_error=OSError("cosign not found"))

        with self.assertRaises(ImageSignatureError):
            verify_image_digest_signature(
                "sha256:" + "c" * 64, "cosign.pub", "image.sig", process_runner=runner
            )

    def test_process_timeout_is_wrapped(self) -> None:
        runner = _RecordingRunner(
            raise_error=subprocess.TimeoutExpired(cmd=["cosign"], timeout=30.0)
        )

        with self.assertRaises(ImageSignatureError):
            verify_image_digest_signature(
                "sha256:" + "d" * 64, "cosign.pub", "image.sig", process_runner=runner
            )

    def test_vulnerable_cosign_version_is_rejected_before_verification(self) -> None:
        runner = _RecordingRunner(version="v3.1.2")

        with self.assertRaises(ImageSignatureError) as context:
            verify_image_digest_signature(
                "sha256:" + "d" * 64,
                "cosign.pub",
                "image.sigstore.json",
                process_runner=runner,
            )

        self.assertIn("qualified range", context.exception.message)
        self.assertEqual(len(runner.calls), 1)

    def test_future_unqualified_major_version_is_rejected(self) -> None:
        runner = _RecordingRunner(version="v4.0.0")

        with self.assertRaises(ImageSignatureError):
            verify_image_digest_signature(
                "sha256:" + "d" * 64,
                "cosign.pub",
                "image.sigstore.json",
                process_runner=runner,
            )

        self.assertEqual(len(runner.calls), 1)

    def test_temp_blob_file_is_deleted_on_success(self) -> None:
        paths: list[str] = []

        def runner(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            if command[1:3] == ["version", "--json"]:
                return subprocess.CompletedProcess(
                    command, 0, '{"gitVersion":"v3.1.3"}', ""
                )
            paths.append(command[-1])
            return subprocess.CompletedProcess(command, 0, "", "")

        verify_image_digest_signature(
            "sha256:" + "e" * 64, "cosign.pub", "image.sig", process_runner=runner
        )

        self.assertFalse(os.path.exists(paths[0]))

    def test_temp_blob_file_is_deleted_on_failure(self) -> None:
        paths: list[str] = []

        def runner(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            if command[1:3] == ["version", "--json"]:
                return subprocess.CompletedProcess(
                    command, 0, '{"gitVersion":"v3.1.3"}', ""
                )
            paths.append(command[-1])
            return subprocess.CompletedProcess(command, 1, "", "rejected")

        with self.assertRaises(ImageSignatureError):
            verify_image_digest_signature(
                "sha256:" + "f" * 64, "cosign.pub", "image.sig", process_runner=runner
            )

        self.assertFalse(os.path.exists(paths[0]))

    def test_empty_digest_is_rejected_before_any_process_call(self) -> None:
        runner = _RecordingRunner()

        with self.assertRaises(ImageSignatureError):
            verify_image_digest_signature("", "cosign.pub", "image.sig", process_runner=runner)

        self.assertEqual(runner.calls, [])


if __name__ == "__main__":
    unittest.main()
