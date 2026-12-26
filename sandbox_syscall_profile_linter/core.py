"""Core OCI/container seccomp JSON linter for AI code-execution sandboxes."""
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional, Tuple


class ProfileLintError(ValueError):
    """Raised when a seccomp JSON profile is structurally invalid."""


SAFE_DEFAULT_ACTIONS = {"SCMP_ACT_ERRNO", "SCMP_ACT_KILL", "SCMP_ACT_KILL_PROCESS", "SCMP_ACT_KILL_THREAD"}
ALLOWING_ACTIONS = {"SCMP_ACT_ALLOW", "SCMP_ACT_LOG", "SCMP_ACT_TRACE"}

CRITICAL_ESCAPE_SYSCALLS: Dict[str, str] = {
    "ptrace": "Allows inspecting/injecting memory of sibling processes.",
    "process_vm_readv": "Allows direct cross-process memory reads.",
    "process_vm_writev": "Allows direct cross-process memory writes.",
    "mount": "Allows filesystem mounts and container escape setups.",
    "umount": "Allows unmounting sandbox isolation paths.",
    "umount2": "Allows forced filesystem unmounts.",
    "pivot_root": "Allows changing root mount namespace.",
    "init_module": "Allows loading arbitrary kernel modules.",
    "finit_module": "Allows loading kernel modules from file descriptors.",
    "delete_module": "Allows unloading kernel security modules.",
    "kexec_load": "Allows loading a new kernel image.",
    "kexec_file_load": "Allows loading a signed/unsigned kernel image.",
    "bpf": "Allows loading eBPF programs into kernel space.",
    "open_by_handle_at": "Classic container escape via host inode handle brute-force.",
    "reboot": "Allows rebooting or halting the host/VM.",
    "swapon": "Allows modifying swap devices.",
    "swapoff": "Allows disabling swap devices.",
}

HIGH_RISK_SYSCALLS: Dict[str, str] = {
    "unshare": "Allows creating new user/mount namespaces for privilege escalation.",
    "setns": "Allows joining another process namespace.",
    "clone": "Can create new namespaces when CLONE_NEWUSER/CLONE_NEWNS flags are unfiltered.",
    "keyctl": "Kernel keyring manipulation can leak host/container secrets.",
    "add_key": "Kernel keyring injection vector.",
    "perf_event_open": "Hardware performance counters enable side-channel attacks.",
    "userfaultfd": "Often abused in kernel use-after-free heap spraying.",
    "io_uring_setup": "Large kernel attack surface frequently disabled in sandboxes.",
}

SEVERITY_PENALTIES = {"critical": 35, "high": 20, "medium": 10, "low": 5}


@dataclass(frozen=True)
class LinterPolicy:
    """Hardening policy requirements for AI sandbox seccomp profiles."""

    require_default_deny: bool = True
    require_no_new_privs: bool = True
    require_architecture_pin: bool = True
    extra_forbidden_syscalls: Tuple[str, ...] = ()


@dataclass(frozen=True)
class ProfileFinding:
    """Single security or hardening issue discovered in a seccomp profile."""

    rule_id: str
    severity: str
    syscall: Optional[str]
    message: str
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "syscall": self.syscall,
            "message": self.message,
            "remediation": self.remediation,
        }


@dataclass(frozen=True)
class LintReport:
    """Aggregated seccomp profile audit outcome and hardening score."""

    profile_name: str
    default_action: str
    no_new_privs: Optional[bool]
    findings: Tuple[ProfileFinding, ...]
    hardening_score: int
    passed: bool

    def to_dict(self) -> Dict[str, Any]:
        return {
            "profile_name": self.profile_name,
            "default_action": self.default_action,
            "no_new_privs": self.no_new_privs,
            "findings": [f.to_dict() for f in self.findings],
            "hardening_score": self.hardening_score,
            "passed": self.passed,
        }


class SeccompProfileLinter:
    """Lints OCI seccomp JSON profiles against sandbox escape and privilege risks."""

    def __init__(self, policy: Optional[LinterPolicy] = None) -> None:
        self._policy = policy or LinterPolicy()

    def _extract_no_new_privs(self, profile: Dict[str, Any]) -> Optional[bool]:
        if "noNewPrivs" in profile and isinstance(profile["noNewPrivs"], bool):
            return profile["noNewPrivs"]
        if "no_new_privs" in profile and isinstance(profile["no_new_privs"], bool):
            return profile["no_new_privs"]
        sec_ctx = profile.get("securityContext")
        if isinstance(sec_ctx, dict) and isinstance(sec_ctx.get("allowPrivilegeEscalation"), bool):
            return not sec_ctx["allowPrivilegeEscalation"]
        return None

    def lint(self, profile: Dict[str, Any], profile_name: str = "sandbox-seccomp") -> LintReport:
        """Audit an OCI seccomp profile dictionary and return a LintReport."""
        if not isinstance(profile, dict):
            raise ProfileLintError("Seccomp profile must be a JSON object.")

        default_action = profile.get("defaultAction")
        if not isinstance(default_action, str) or not default_action.strip():
            raise ProfileLintError("Seccomp profile must specify a non-empty 'defaultAction'.")
        default_action = default_action.strip()

        syscalls = profile.get("syscalls")
        if syscalls is None:
            syscalls = []
        if not isinstance(syscalls, list):
            raise ProfileLintError("Seccomp profile 'syscalls' field must be a list.")

        findings: List[ProfileFinding] = []

        if self._policy.require_default_deny and default_action not in SAFE_DEFAULT_ACTIONS:
            findings.append(
                ProfileFinding(
                    rule_id="DEFAULT_ALLOW_MISCONFIG",
                    severity="critical",
                    syscall=None,
                    message=f"Unsafe defaultAction '{default_action}' permits unlisted syscalls.",
                    remediation="Set defaultAction to 'SCMP_ACT_ERRNO' or 'SCMP_ACT_KILL_PROCESS'.",
                )
            )

        no_new_privs = self._extract_no_new_privs(profile)
        if self._policy.require_no_new_privs and no_new_privs is not True:
            findings.append(
                ProfileFinding(
                    rule_id="MISSING_NO_NEW_PRIVS",
                    severity="high",
                    syscall=None,
                    message="Sandbox profile lacks 'noNewPrivs: true' (or allowPrivilegeEscalation: false).",
                    remediation="Enable noNewPrivs=true to block setuid/file-capability escalation.",
                )
            )

        archs = profile.get("architectures")
        if self._policy.require_architecture_pin:
            if not isinstance(archs, list) or not archs:
                findings.append(
                    ProfileFinding(
                        rule_id="MISSING_ARCH_PINNING",
                        severity="medium",
                        syscall=None,
                        message="Seccomp profile does not pin allowed 'architectures'.",
                        remediation="Restrict 'architectures' to host ABI (e.g. ['SCMP_ARCH_X86_64']).",
                    )
                )

        # Track explicitly blocked syscalls so deny-list profiles on default-allow can still be audited accurately.
        explicitly_denied = set()
        extra_forbidden = {s.strip() for s in self._policy.extra_forbidden_syscalls if s.strip()}

        for idx, rule in enumerate(syscalls):
            if not isinstance(rule, dict):
                raise ProfileLintError(f"Syscall rule at index {idx} must be an object.")
            action = str(rule.get("action", "")).strip()
            names = rule.get("names")
            if not action or not isinstance(names, list):
                raise ProfileLintError(f"Syscall rule at index {idx} must include 'action' and 'names' list.")
            args_filter = rule.get("args") or []

            if action in SAFE_DEFAULT_ACTIONS:
                for raw_name in names:
                    explicitly_denied.add(str(raw_name).strip())
                continue

            if action not in ALLOWING_ACTIONS:
                continue

            for raw_name in names:
                sname = str(raw_name).strip()
                if sname in CRITICAL_ESCAPE_SYSCALLS or sname in extra_forbidden:
                    reason = CRITICAL_ESCAPE_SYSCALLS.get(sname, "Explicitly forbidden by sandbox policy.")
                    findings.append(
                        ProfileFinding(
                            rule_id="CRITICAL_SYSCALL_ALLOWED",
                            severity="critical",
                            syscall=sname,
                            message=f"High-risk escape syscall '{sname}' is allowed ({action}): {reason}",
                            remediation=f"Remove '{sname}' from allow rules or block with SCMP_ACT_KILL.",
                        )
                    )
                elif sname in HIGH_RISK_SYSCALLS:
                    # Allow clone only if constrained by syscall argument filters.
                    if sname == "clone" and isinstance(args_filter, list) and len(args_filter) > 0:
                        continue
                    findings.append(
                        ProfileFinding(
                            rule_id="HIGH_RISK_SYSCALL_ALLOWED",
                            severity="high",
                            syscall=sname,
                            message=f"Dangerous syscall '{sname}' allowed without strict argument guards: {HIGH_RISK_SYSCALLS[sname]}",
                            remediation=f"Deny '{sname}' or attach strict SCMP_CMP argument masks.",
                        )
                    )

        # If defaultAction is ALLOW, check whether critical escape syscalls were omitted from deny rules.
        if default_action == "SCMP_ACT_ALLOW":
            for crit_name in sorted(CRITICAL_ESCAPE_SYSCALLS.keys()):
                if crit_name not in explicitly_denied:
                    findings.append(
                        ProfileFinding(
                            rule_id="UNBLOCKED_CRITICAL_UNDER_ALLOW_DEFAULT",
                            severity="high",
                            syscall=crit_name,
                            message=f"Critical syscall '{crit_name}' is implicitly permitted under SCMP_ACT_ALLOW.",
                            remediation="Switch to default-deny SCMP_ACT_ERRNO or explicitly block this syscall.",
                        )
                    )

        penalty = sum(SEVERITY_PENALTIES.get(f.severity, 5) for f in findings)
        hardening_score = max(0, 100 - penalty)
        passed = not any(f.severity in ("critical", "high") for f in findings)
        return LintReport(
            profile_name=profile_name,
            default_action=default_action,
            no_new_privs=no_new_privs,
            findings=tuple(findings),
            hardening_score=hardening_score,
            passed=passed,
        )
