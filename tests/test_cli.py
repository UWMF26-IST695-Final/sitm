"""Unit tests for the SITM CLI; no real network operations are performed."""

import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from sitm import cli


class CLITests(unittest.TestCase):
    """Verify command parsing, dispatch, and error handling."""

    def test_no_arguments(self) -> None:
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(cli.main([]), 0)
        self.assertIn("usage:", output.getvalue())

    def test_help(self) -> None:
        for args in (["-h"], ["--help"], ["attack", "--help"], ["probe", "--help"]):
            with self.subTest(args=args), redirect_stdout(io.StringIO()) as output:
                with self.assertRaises(SystemExit) as exc:
                    cli.main(args)
                self.assertEqual(exc.exception.code, 0)
                self.assertIn("usage:", output.getvalue())

    def test_interface_listing(self) -> None:
        for flag in ("-l", "--list", "--list-interfaces"):
            with self.subTest(flag=flag), patch.object(cli, "print_ifaces") as listing:
                self.assertEqual(cli.main([flag]), 0)
                listing.assert_called_once_with()

    def test_probe_placeholder(self) -> None:
        with redirect_stderr(io.StringIO()) as output:
            self.assertEqual(cli.main(["probe"]), 1)
        self.assertIn("not implemented", output.getvalue())

    def test_attack_dispatch(self) -> None:
        with patch.object(cli, "run_attack") as backend:
            self.assertEqual(cli.main(["attack", "eth0", "192.0.2.10"]), 0)
            backend.assert_called_once_with("eth0", "192.0.2.10")

    def test_bad_arguments(self) -> None:
        invalid = (
            ["unknown"],
            ["--unknown"],
            ["attack"],
            ["attack", "eth0"],
            ["attack", "eth0", "999.0.0.1"],
            ["attack", "eth0", "::1"],
            ["attack", "eth0", "192.0.2.10", "extra"],
            ["probe", "eth0"],
            ["-l", "probe"],
        )
        for args in invalid:
            with self.subTest(args=args), redirect_stderr(io.StringIO()):
                with patch.object(cli, "run_attack") as backend:
                    with self.assertRaises(SystemExit) as exc:
                        cli.main(args)
                    self.assertEqual(exc.exception.code, 2)
                    backend.assert_not_called()

    def test_backend_errors(self) -> None:
        for error in (ValueError("unknown interface"), RuntimeError("lab error"), OSError("permission denied")):
            with self.subTest(error=error), redirect_stderr(io.StringIO()) as output:
                with patch.object(cli, "run_attack", side_effect=error):
                    self.assertEqual(cli.main(["attack", "eth0", "192.0.2.10"]), 1)
                self.assertIn(str(error), output.getvalue())


if __name__ == "__main__":
    unittest.main()

