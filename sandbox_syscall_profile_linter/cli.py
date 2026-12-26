"""CLI entrypoint for sandbox-syscall-profile-linter."""
import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import ProfileLintError, SeccompProfileLinter


def _run_demo() -> Dict[str, Any]:
    linter = SeccompProfileLinter()
    hardened = {
        "defaultAction": "SCMP_ACT_ERRNO",
        "noNewPrivs": True,
        "architectures": ["SCMP_ARCH_X86_64"],
        "syscalls": [
            {"names": ["read", "write", "mmap", "exit_group"], "action": "SCMP_ACT_ALLOW"},
            {"names": ["ptrace", "mount", "bpf", "kexec_load", "init_module"], "action": "SCMP_ACT_KILL"},
        ],
    }
    vulnerable = {
        "defaultAction": "SCMP_ACT_ALLOW",
        "noNewPrivs": False,
        "syscalls": [
            {"names": ["ptrace", "bpf", "mount"], "action": "SCMP_ACT_ALLOW"},
        ],
    }
    return {
        "demo": True,
        "hardened_profile": linter.lint(hardened, profile_name="hardened-ai-sandbox").to_dict(),
        "vulnerable_profile": linter.lint(vulnerable, profile_name="vulnerable-ai-sandbox").to_dict(),
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sandbox-syscall-profile-linter",
        description="Audit AI sandbox seccomp JSON profiles for escape syscalls and misconfigurations.",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in hardened vs vulnerable profile lint")
    parser.add_argument("--input", type=str, help="Path to OCI seccomp JSON profile")
    args = parser.parse_args(argv)

    if args.demo:
        print(json.dumps(_run_demo(), indent=2))
        return 0

    if not args.input:
        parser.error("Provide --input <seccomp.json> or --demo")

    try:
        path = Path(args.input)
        raw = json.loads(path.read_text(encoding="utf-8"))
        linter = SeccompProfileLinter()
        report = linter.lint(raw, profile_name=path.stem)
        print(json.dumps(report.to_dict(), indent=2))
        return 0 if report.passed else 2
    except (OSError, json.JSONDecodeError, ProfileLintError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
