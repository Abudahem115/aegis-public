"""Host-command resolution proofs for supported Cosign installations."""

import unittest
from unittest.mock import patch

from local.docker.resolve_cosign_executable import resolve_cosign_executable


class ResolveCosignExecutableTests(unittest.TestCase):
    def test_standard_cosign_command_has_precedence(self) -> None:
        with patch(
            "local.docker.resolve_cosign_executable.shutil.which",
            side_effect=("C:/tools/cosign.exe", "C:/winget/cosign.exe"),
        ) as which:
            result = resolve_cosign_executable()

        self.assertEqual(result, "C:/tools/cosign.exe")
        which.assert_called_once_with("cosign")

    def test_winget_alias_is_used_when_standard_command_is_absent(self) -> None:
        with patch(
            "local.docker.resolve_cosign_executable.shutil.which",
            side_effect=(None, "C:/winget/cosign-windows-amd64.exe"),
        ):
            result = resolve_cosign_executable()

        self.assertEqual(result, "C:/winget/cosign-windows-amd64.exe")

    def test_missing_cosign_keeps_stable_failure_command(self) -> None:
        with patch(
            "local.docker.resolve_cosign_executable.shutil.which",
            return_value=None,
        ):
            result = resolve_cosign_executable()

        self.assertEqual(result, "cosign")


if __name__ == "__main__":
    unittest.main()
