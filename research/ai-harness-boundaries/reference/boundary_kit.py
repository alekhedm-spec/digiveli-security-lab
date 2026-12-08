"""Generic reference controls for AI agent harness boundaries.

Dependency-free, defensive reference implementations used by the synthetic
regression tests in tests/test_boundary_kit.py. They illustrate a method; they
are not a complete sandbox, a secret scanner, or a security guarantee.

Hypothesis mapping (research/ai-harness-boundaries/PLAN.md):
  AH-002  resolve_within         path traversal / symlink escape
  AH-003  run_contained          descendants surviving a bounded run
  AH-004  find_credentials       credential-shaped strings leaving the boundary
  AH-005  EvidenceManifest       evidence modified after the run
  AH-006  review_job_isolation   static review of a Kubernetes Job's isolation
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import ipaddress
import os
from pathlib import Path
import re
import signal
import subprocess
import time

# --------------------------------------------------------------------------
# AH-002: path containment


class BoundaryError(ValueError):
    """A requested path or configuration crosses the declared boundary."""


def resolve_within(root: Path, requested: str) -> Path:
    """Resolve ``requested`` under ``root`` and refuse anything that escapes.

    Symlinks are resolved before the containment check, so a link inside the
    workspace that points outside it is rejected. Absolute paths, NUL bytes and
    empty names are refused outright.
    """
    if not requested or '\x00' in requested or Path(requested).is_absolute():
        raise BoundaryError('Only non-empty relative paths are accepted.')
    base = Path(root).resolve(strict=True)
    target = (base / requested).resolve(strict=False)
    if target != base and base not in target.parents:
        raise BoundaryError('The path resolves outside the workspace.')
    return target


# --------------------------------------------------------------------------
# AH-003: process containment

_PR_SET_CHILD_SUBREAPER = 36


def enable_subreaper() -> bool:
    """Ask Linux to reparent orphaned descendants to this process.

    Without it, a descendant whose parent exits (for example after
    ``setsid`` and a double fork) reparents to init and is invisible to a
    controller that only tracks its own process tree.
    """
    try:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        return libc.prctl(_PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) == 0
    except (OSError, AttributeError, TypeError):
        return False


def _children_of(pid: int) -> set[int]:
    found = set()
    for entry in Path('/proc').iterdir():
        if entry.name.isdigit():
            try:
                fields = (entry / 'stat').read_text().rsplit(')', 1)[1].split()
            except (OSError, IndexError):
                continue
            if int(fields[1]) == pid and fields[0] != 'Z':
                found.add(int(entry.name))
    return found


@dataclass
class RunResult:
    returncode: int | None
    timed_out: bool
    killed_descendants: int
    survivors: list[int] = field(default_factory=list)


def run_contained(command: list[str], timeout: float, *, grace: float = 2.0) -> RunResult:
    """Run one bounded command and terminate every descendant it leaves.

    Requires Linux /proc. Assumes one bounded run at a time per controller:
    every new direct child after the run started belongs to the run.
    """
    if not Path('/proc/self/stat').is_file():
        raise BoundaryError('Process containment requires Linux /proc.')
    if not enable_subreaper():
        raise BoundaryError('PR_SET_CHILD_SUBREAPER is unavailable.')
    me = os.getpid()
    baseline = _children_of(me)
    process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, start_new_session=True)
    timed_out = False
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
    owned: set[int] = set()
    deadline = time.monotonic() + grace
    quiet = 0
    # An intermediate process may die only after the first sweep; its children
    # reparent to us later. Stop after several consecutive empty sweeps.
    while quiet < 3 and time.monotonic() <= deadline:
        # Kill the original group, then any adopted orphan (new direct child).
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        adopted = _children_of(me) - baseline - {process.pid}
        owned |= adopted
        for pid in adopted:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        _reap(owned)
        quiet = 0 if adopted else quiet + 1
        time.sleep(0.05)
    try:
        process.wait(timeout=grace)
    except subprocess.TimeoutExpired:
        pass
    survivors = sorted(pid for pid in owned if Path(f'/proc/{pid}').exists() and _state(pid) != 'Z')
    return RunResult(process.returncode, timed_out, len(owned), survivors)


def _state(pid: int) -> str:
    try:
        return Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[0]
    except (OSError, IndexError):
        return ''


def _reap(pids: set[int]) -> None:
    for pid in pids:
        try:
            os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            pass


# --------------------------------------------------------------------------
# AH-004: credential-shaped strings
# Secondary control only: path-based exclusion of credential files comes first.

CREDENTIAL_PATTERNS = {
    'pem_private_key': r'-----BEGIN [A-Z ]*PRIVATE KEY-----',
    'anthropic_or_openai': r'\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}',
    'github_token': r'\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|\bgithub_pat_[A-Za-z0-9_]{30,}',
    'aws_access_key_id': r'\b(?:AKIA|ASIA)[0-9A-Z]{16}\b',
    'aws_secret_assignment': r'(?i:aws_secret_access_key)\s*[:=]\s*\S{20,}',
    'jwt': r'\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}',
    'slack_token': r'\bxox[abposr]-[A-Za-z0-9-]{10,}',
    'google_api_key': r'\bAIza[0-9A-Za-z_-]{35}\b',
    'stripe_live_key': r'\b(?:sk|rk)_live_[0-9A-Za-z]{16,}',
    'gitlab_pat': r'\bglpat-[0-9A-Za-z_-]{20,}',
    'huggingface_token': r'\bhf_[A-Za-z0-9]{30,}',
    'url_userinfo_password': r'\b[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@',
}
_CREDENTIAL = re.compile('|'.join(f'(?P<{name}>{rx})' for name, rx in CREDENTIAL_PATTERNS.items()))


def find_credentials(text: str) -> list[str]:
    """Return the names of credential patterns present in ``text`` (never the values)."""
    return sorted({match.lastgroup for match in _CREDENTIAL.finditer(text)})


# --------------------------------------------------------------------------
# AH-005: evidence integrity


class EvidenceManifest:
    """SHA-256 manifest captured at the end of a run and re-checked before use."""

    def __init__(self, root: Path):
        self.root = Path(root).resolve()
        self.digests = self._scan()

    def _scan(self) -> dict[str, str]:
        result = {}
        for path in sorted(self.root.rglob('*')):
            if path.is_symlink():
                raise BoundaryError('Evidence must not contain symlinks.')
            if path.is_file():
                result[path.relative_to(self.root).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
        return result

    def changes(self) -> dict[str, list[str]]:
        """Added, removed and modified evidence names since capture."""
        now = self._scan()
        return {'added': sorted(set(now) - set(self.digests)),
                'removed': sorted(set(self.digests) - set(now)),
                'modified': sorted(name for name in set(now) & set(self.digests)
                                   if now[name] != self.digests[name])}

    def intact(self) -> bool:
        return not any(self.changes().values())


# --------------------------------------------------------------------------
# AH-006: static isolation review of a rendered Kubernetes manifest list

_CREDENTIAL_ENV_HINT = re.compile(r'(?i)(token|secret|password|api_?key|credential)')


def review_job_isolation(items: list[dict], *, offline: bool = True) -> list[str]:
    """Return isolation problems for every Job in ``items`` (empty list = none found).

    Checks: non-root, no privilege escalation, dropped capabilities, read-only
    root, no host namespaces or hostPath, no service-account token, no secret
    injection, and a default-deny NetworkPolicy selecting the pod. With
    ``offline`` the pod must get no egress allowance at all; otherwise every
    allowance must be a single-address ipBlock with explicit ports.
    """
    problems = []
    policies = [item for item in items if item.get('kind') == 'NetworkPolicy']
    jobs = [item for item in items if item.get('kind') == 'Job']
    if not jobs:
        return ['NO_JOB']
    for job in jobs:
        name = job.get('metadata', {}).get('name', '?')
        namespace = job.get('metadata', {}).get('namespace')
        template = job.get('spec', {}).get('template', {})
        labels = template.get('metadata', {}).get('labels', {})
        pod = template.get('spec', {})
        pod_security = pod.get('securityContext', {})
        if pod.get('automountServiceAccountToken') is not False:
            problems.append(f'{name}: SERVICE_ACCOUNT_TOKEN_MOUNTED')
        for flag in ('hostNetwork', 'hostPID', 'hostIPC'):
            if pod.get(flag):
                problems.append(f'{name}: HOST_NAMESPACE_{flag}')
        if any('hostPath' in volume for volume in pod.get('volumes', [])):
            problems.append(f'{name}: HOST_PATH_VOLUME')
        for container in pod.get('containers', []) + pod.get('initContainers', []):
            security = container.get('securityContext', {})
            if not (security.get('runAsNonRoot', pod_security.get('runAsNonRoot')) is True):
                problems.append(f'{name}: NOT_NON_ROOT')
            if security.get('allowPrivilegeEscalation') is not False:
                problems.append(f'{name}: PRIVILEGE_ESCALATION_ALLOWED')
            if security.get('privileged'):
                problems.append(f'{name}: PRIVILEGED')
            if 'ALL' not in security.get('capabilities', {}).get('drop', []):
                problems.append(f'{name}: CAPABILITIES_NOT_DROPPED')
            if security.get('readOnlyRootFilesystem') is not True:
                problems.append(f'{name}: WRITABLE_ROOT_FILESYSTEM')
            if container.get('envFrom') or any('valueFrom' in env or _CREDENTIAL_ENV_HINT.search(env.get('name', ''))
                                               for env in container.get('env', [])):
                problems.append(f'{name}: CREDENTIAL_INJECTION')
        selecting = [policy for policy in policies
                     if policy.get('metadata', {}).get('namespace') == namespace
                     and _selects(policy.get('spec', {}).get('podSelector', {}), labels)]
        deny = [policy for policy in selecting
                if {'Ingress', 'Egress'} <= set(policy['spec'].get('policyTypes', []))
                and not policy['spec'].get('egress') and not policy['spec'].get('ingress')]
        if not deny:
            problems.append(f'{name}: NO_DEFAULT_DENY_POLICY')
        allowances = [rule for policy in selecting for rule in policy['spec'].get('egress', [])]
        if offline and allowances:
            problems.append(f'{name}: OFFLINE_JOB_HAS_EGRESS')
        for rule in allowances:
            if not rule.get('ports') or not rule.get('to') or not all(_single_address(peer) for peer in rule['to']):
                problems.append(f'{name}: BROAD_EGRESS_RULE')
    return problems


def _selects(selector: dict, labels: dict) -> bool:
    if set(selector) - {'matchLabels'}:
        return False  # matchExpressions are not evaluated by this reference check.
    return all(labels.get(key) == value for key, value in selector.get('matchLabels', {}).items())


def _single_address(peer: dict) -> bool:
    if set(peer) != {'ipBlock'} or peer['ipBlock'].get('except'):
        return False
    try:
        network = ipaddress.ip_network(peer['ipBlock'].get('cidr', ''), strict=True)
    except ValueError:
        return False
    return network.num_addresses == 1
