"""Unit tests for sandbox-syscall-profile-linter."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from sandbox_syscall_profile_linter import (
    LinterPolicy,
    ProfileLintError,
    SeccompProfileLinter,
)
from sandbox_syscall_profile_linter.cli import main


class TestSandboxSyscallProfileLinter(unittest.TestCase):
    def setUp(self) -> None:
        self.linter = SeccompProfileLinter()

    def test_hardened_default_deny_profile_passes(self) -> None:
        profile = {
            "defaultAction": "SCMP_ACT_ERRNO",
            "noNewPrivs": True,
            "architectures": ["SCMP_ARCH_X86_64"],
            "syscalls": [
                {"names": ["read", "write", "futex", "exit_group"], "action": "SCMP_ACT_ALLOW"},
                {"names": ["ptrace", "mount", "bpf", "kexec_load", "init_module"], "action": "SCMP_ACT_KILL"},
            ],
        }
        rep = self.linter.lint(profile, profile_name="clean")
        self.assertTrue(rep.passed)
        self.assertEqual(rep.hardening_score, 100)
        self.assertEqual(len(rep.findings), 0)

    def test_flags_critical_syscalls_and_default_allow(self) -> None:
        profile = {
            "defaultAction": "SCMP_ACT_ALLOW",
            "noNewPrivs": False,
            "syscalls": [
                {"names": ["ptrace", "mount", "bpf", "kexec_load", "init_module"], "action": "SCMP_ACT_ALLOW"},
            ],
        }
        rep = self.linter.lint(profile)
        self.assertFalse(rep.passed)
        self.assertLess(rep.hardening_score, 30)
        rules = {f.rule_id for f in rep.findings}
        self.assertIn("DEFAULT_ALLOW_MISCONFIG", rules)
        self.assertIn("MISSING_NO_NEW_PRIVS", rules)
        self.assertIn("CRITICAL_SYSCALL_ALLOWED", rules)

    def test_conditional_clone_with_args_is_permitted_unfiltered_is_flagged(self) -> None:
        filtered = {
            "defaultAction": "SCMP_ACT_ERRNO",
            "noNewPrivs": True,
            "architectures": ["SCMP_ARCH_X86_64"],
            "syscalls": [
                {
                    "names": ["clone"],
                    "action": "SCMP_ACT_ALLOW",
                    "args": [{"index": 0, "value": 2114060288, "op": "SCMP_CMP_MASKED_EQ"}],
                }
            ],
        }
        self.assertTrue(self.linter.lint(filtered).passed)

        unfiltered = {
            "defaultAction": "SCMP_ACT_ERRNO",
            "noNewPrivs": True,
            "architectures": ["SCMP_ARCH_X86_64"],
            "syscalls": [{"names": ["clone"], "action": "SCMP_ACT_ALLOW"}],
        }
        rep = self.linter.lint(unfiltered)
        self.assertFalse(rep.passed)
        self.assertIn("HIGH_RISK_SYSCALL_ALLOWED", {f.rule_id for f in rep.findings})

    def test_security_context_privilege_escalation_mapping(self) -> None:
        profile = {
            "defaultAction": "SCMP_ACT_ERRNO",
            "architectures": ["SCMP_ARCH_AARCH64"],
            "securityContext": {"allowPrivilegeEscalation": False},
            "syscalls": [],
        }
        rep = self.linter.lint(profile)
        self.assertTrue(rep.passed)
        self.assertTrue(rep.no_new_privs)

    def test_extra_forbidden_syscalls_policy(self) -> None:
        custom_linter = SeccompProfileLinter(LinterPolicy(extra_forbidden_syscalls=("socket",)))
        profile = {
            "defaultAction": "SCMP_ACT_ERRNO",
            "noNewPrivs": True,
            "architectures": ["SCMP_ARCH_X86_64"],
            "syscalls": [{"names": ["socket"], "action": "SCMP_ACT_ALLOW"}],
        }
        rep = custom_linter.lint(profile)
        self.assertFalse(rep.passed)
        self.assertEqual(rep.findings[0].syscall, "socket")

    def test_malformed_profile_raises(self) -> None:
        with self.assertRaises(ProfileLintError):
            self.linter.lint({})
        with self.assertRaises(ProfileLintError):
            self.linter.lint({"defaultAction": "SCMP_ACT_ERRNO", "syscalls": "bad"})

    def test_cli_demo_and_input(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["--demo"])
        self.assertEqual(code, 0)
        demo_out = json.loads(buf.getvalue())
        self.assertTrue(demo_out["hardened_profile"]["passed"])
        self.assertFalse(demo_out["vulnerable_profile"]["passed"])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "seccomp.json"
            p.write_text(
                json.dumps({
                    "defaultAction": "SCMP_ACT_ERRNO",
                    "noNewPrivs": True,
                    "architectures": ["SCMP_ARCH_X86_64"],
                    "syscalls": [],
                }),
                encoding="utf-8",
            )
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                code2 = main(["--input", str(p)])
            self.assertEqual(code2, 0)
            self.assertTrue(json.loads(buf2.getvalue())["passed"])


if __name__ == "__main__":
    unittest.main()
