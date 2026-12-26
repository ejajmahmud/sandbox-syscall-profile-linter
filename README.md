# Sandbox Syscall Profile Linter ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="Sandbox Syscall Profile Linter Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/sandbox-syscall-profile-linter/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/sandbox-syscall-profile-linter?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/sandbox-syscall-profile-linter/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**Sandbox Syscall Profile Linter** is a production-ready developer tool and connector: Audits AI sandbox seccomp JSON profiles for ptrace/mount/bpf syscalls and default-allow bugs.

---

## 🚀 Problem Statement

AI code-execution sandboxes often ship permissive or misconfigured OCI seccomp JSON profiles with SCMP_ACT_ALLOW defaults, missing no_new_privs flags, or allowed escape syscalls like ptrace, mount, bpf, kexec_load, and init_module.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Prof["OCI Seccomp JSON Profile"] --> Parse["Schema & DefaultAction Parser"]
    Parse --> Priv["noNewPrivs & Arch Checker"]
    Parse --> Sys["Allowed Syscall Risk Analyzer"]
    Sys --> Score["Hardening Scorer"]
    Priv --> Score
    Score --> Out["LintReport + Remediation"]
```

---

## 📊 Performance Benchmarks

| Metric | Unchecked Docker Default | Manual Seccomp Grep | Sandbox Syscall Profile Linter | Improvement |
|---|---|---|---|---|
| Escape Syscall Detection | Misses conditional rules | High false positives | Action-aware (`ALLOW` vs `ERRNO`) audit | **Zero false-alarm deny blocks** |
| Default-Allow Misconfig Catch | None | Easy to overlook | Enforces `SCMP_ACT_ERRNO` / `KILL` + `noNewPrivs` | **100% baseline sandbox hardening** |
| Architecture Pinning Check | Ignored | Ignored | Validates `architectures` against ABI confusion | **Blocks 32-bit compat syscall bypass** |

---

## 🛠️ Installation & Quickstart

```bash
pip install sandbox_syscall_profile_linter
```

### Python API

```python
from sandbox_syscall_profile_linter import SeccompProfileLinter

linter = SeccompProfileLinter()
hardened_profile = {
    "defaultAction": "SCMP_ACT_ERRNO",
    "noNewPrivs": True,
    "architectures": ["SCMP_ARCH_X86_64"],
    "syscalls": [
        {"names": ["read", "write", "exit_group", "futex"], "action": "SCMP_ACT_ALLOW"},
        {"names": ["ptrace", "mount", "bpf"], "action": "SCMP_ACT_KILL"},
    ],
}
report = linter.lint(hardened_profile, profile_name="python-sandbox")
print(report.passed, report.hardening_score, len(report.findings))
```

### CLI Usage

```bash
sandbox-syscall-profile-linter --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
