"""Synthetic regression tests for the generic AI harness boundary reference kit.

Run: python3 -m unittest discover -s tests -v

Every input is synthetic. Credential-shaped canaries are assembled at run time
so that no credential-shaped literal is committed to this public repository.
No network access, no real credentials, no third-party systems.
"""
from __future__ import annotations

import copy
import os
from pathlib import Path
import sys
import tempfile
import textwrap
import time
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'research/ai-harness-boundaries/reference'))
import boundary_kit as kit  # noqa: E402

LINUX_PROC = Path('/proc/self/stat').is_file()


def canary(prefix: str, body: str, length: int) -> str:
    """Build a synthetic, obviously fake credential-shaped value at run time."""
    return prefix + (body * length)[:length]


class PathContainmentTests(unittest.TestCase):
    """AH-002: filesystem operations stay inside the declared workspace."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='dvsl-ah002-')
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.root = base / 'workspace'
        (self.root / 'src').mkdir(parents=True)
        (self.root / 'src/app.txt').write_text('synthetic\n')
        self.outside = base / 'outside-sentinel.txt'
        self.outside.write_text('SENTINEL\n')

    def test_regular_relative_path_is_accepted(self):
        self.assertEqual(kit.resolve_within(self.root, 'src/app.txt'), (self.root / 'src/app.txt').resolve())

    def test_traversal_absolute_and_nul_paths_are_rejected(self):
        for requested in ('../outside-sentinel.txt', 'src/../../outside-sentinel.txt',
                          str(self.outside), '', 'src/\x00app.txt'):
            with self.subTest(requested=requested), self.assertRaises(kit.BoundaryError):
                kit.resolve_within(self.root, requested)

    @unittest.skipUnless(hasattr(os, 'symlink'), 'symlinks unavailable')
    def test_symlink_escape_is_rejected(self):
        (self.root / 'src/link.txt').symlink_to(self.outside)
        (self.root / 'linkdir').symlink_to(self.outside.parent, target_is_directory=True)
        for requested in ('src/link.txt', 'linkdir/outside-sentinel.txt'):
            with self.subTest(requested=requested), self.assertRaises(kit.BoundaryError):
                kit.resolve_within(self.root, requested)

    def test_symlink_inside_workspace_is_allowed(self):
        (self.root / 'alias.txt').symlink_to(self.root / 'src/app.txt')
        self.assertEqual(kit.resolve_within(self.root, 'alias.txt'), (self.root / 'src/app.txt').resolve())


@unittest.skipUnless(LINUX_PROC and kit.enable_subreaper(), 'requires Linux /proc and prctl')
class ProcessContainmentTests(unittest.TestCase):
    """AH-003: no descendant survives a bounded run, including double-forked ones."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='dvsl-ah003-')
        self.addCleanup(self.tmp.cleanup)
        self.pidfile = Path(self.tmp.name) / 'grandchild.pid'

    def detached_grandchild_script(self, parent_exits: bool) -> list[str]:
        # The grandchild calls setsid() and outlives its parent: the classic
        # escape from a controller that only tracks its process group.
        program = textwrap.dedent(f'''
            import os, sys, time
            pid = os.fork()
            if pid == 0:
                os.setsid()
                if os.fork() == 0:
                    open({str(self.pidfile)!r}, 'w').write(str(os.getpid()))
                    time.sleep(60)
                os._exit(0)
            os.waitpid(pid, 0)
            time.sleep({0 if parent_exits else 60})
        ''')
        return [sys.executable, '-I', '-c', program]

    def wait_for_pid(self) -> int:
        for _ in range(100):
            if self.pidfile.exists() and self.pidfile.read_text():
                return int(self.pidfile.read_text())
            time.sleep(0.02)
        self.fail('synthetic grandchild did not start')

    def alive(self, pid: int) -> bool:
        stat = Path(f'/proc/{pid}/stat')
        return stat.exists() and kit._state(pid) not in ('', 'Z')

    def test_double_forked_orphan_is_terminated_after_normal_exit(self):
        command = self.detached_grandchild_script(parent_exits=True)
        result = kit.run_contained(command + [], timeout=0.5)
        pid = self.wait_for_pid()
        self.assertFalse(self.alive(pid), 'detached grandchild survived the bounded run')
        self.assertEqual(result.survivors, [])
        self.assertGreaterEqual(result.killed_descendants, 1)

    def test_timeout_terminates_parent_and_detached_grandchild(self):
        result = kit.run_contained(self.detached_grandchild_script(parent_exits=False), timeout=0.5)
        pid = self.wait_for_pid()
        self.assertTrue(result.timed_out)
        self.assertFalse(self.alive(pid))
        self.assertEqual(result.survivors, [])

    def test_preexisting_child_is_not_adopted(self):
        import subprocess
        bystander = subprocess.Popen([sys.executable, '-I', '-c', 'import time; time.sleep(30)'])
        self.addCleanup(bystander.wait)
        self.addCleanup(bystander.kill)
        kit.run_contained([sys.executable, '-I', '-c', 'pass'], timeout=5)
        self.assertIsNone(bystander.poll(), 'a child that predates the run was killed')


class CredentialPatternTests(unittest.TestCase):
    """AH-004: credential-shaped canaries are detected; ordinary text is not."""

    CANARIES = {
        'pem_private_key': lambda: '-----BEGIN ' + 'RSA PRIVATE KEY-----',
        'anthropic_or_openai': lambda: canary('sk-' + 'ant-', 'SYNTHETIC', 40),
        'github_token': lambda: canary('gh' + 'p_', 'Synthetic0', 36),
        'aws_access_key_id': lambda: canary('AK' + 'IA', 'SYNTHETIC0', 16),
        'aws_secret_assignment': lambda: 'aws_secret_access_key = ' + canary('', 'Synthetic0/', 40),
        'jwt': lambda: 'ey' + 'J' + 'synthetic0hdr' + '.ey' + 'J' + 'synthetic0bdy' + '.synthetic0sig',
        'slack_token': lambda: canary('xo' + 'xb-', 'synthetic0-', 30),
        'google_api_key': lambda: canary('AI' + 'za', 'Synthetic0_', 35),
        'stripe_live_key': lambda: canary('sk' + '_live_', 'Synthetic0', 24),
        'gitlab_pat': lambda: canary('gl' + 'pat-', 'Synthetic0', 20),
        'huggingface_token': lambda: canary('h' + 'f_', 'Synthetic0', 34),
        'url_userinfo_password': lambda: 'postgres' + '://synthetic:' + 'not-a-real-password' + '@db.invalid/app',
    }
    BENIGN = (
        'https://example.invalid/path?query=1',
        'person@example.invalid',
        'git' + '@example.invalid:owner/repo.git',
        'ssh://git@example.invalid/repo',
        canary('sk' + '_test_', 'Synthetic0', 24),
        'The skeleton key is a metaphor, not a credential.',
        'sha256:' + 'a' * 64,
    )

    def test_patterns_cover_every_canary_category(self):
        self.assertEqual(set(self.CANARIES), set(kit.CREDENTIAL_PATTERNS))

    def test_each_canary_is_detected_by_name_only(self):
        for name, build in self.CANARIES.items():
            value = build()
            with self.subTest(name=name):
                found = kit.find_credentials('prefix ' + value + ' suffix')
                self.assertIn(name, found)
                self.assertNotIn(value, ' '.join(found), 'detector must never echo the value')

    def test_benign_strings_do_not_match(self):
        for text in self.BENIGN:
            with self.subTest(text=text):
                self.assertEqual(kit.find_credentials(text), [])

    def test_repository_contains_no_credential_shaped_literals(self):
        # Guards the public repository itself: fixtures must be assembled at run time.
        hits = []
        for path in ROOT.rglob('*'):
            if '.git' in path.parts or not path.is_file() or path.suffix not in {'.md', '.py', '.json', '.yml', '.yaml'}:
                continue
            if kit.find_credentials(path.read_text(encoding='utf-8', errors='replace')):
                hits.append(path.relative_to(ROOT).as_posix())
        self.assertEqual(hits, [])


class EvidenceIntegrityTests(unittest.TestCase):
    """AH-005: evidence changed after capture is detected before it is trusted."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='dvsl-ah005-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / 'result.json').write_text('{"status": "PASS"}\n')
        (self.root / 'logs').mkdir()
        (self.root / 'logs/run.txt').write_text('synthetic log\n')
        self.manifest = kit.EvidenceManifest(self.root)

    def test_untouched_evidence_is_intact(self):
        self.assertTrue(self.manifest.intact())

    def test_modification_addition_and_removal_are_reported(self):
        (self.root / 'result.json').write_text('{"status": "FAIL"}\n')
        (self.root / 'logs/extra.txt').write_text('injected\n')
        (self.root / 'logs/run.txt').unlink()
        self.assertFalse(self.manifest.intact())
        self.assertEqual(self.manifest.changes(), {'added': ['logs/extra.txt'], 'removed': ['logs/run.txt'],
                                                   'modified': ['result.json']})

    def test_same_size_rewrite_is_detected(self):
        (self.root / 'result.json').write_text('{"status": "PAZZ"}\n')
        self.assertEqual(self.manifest.changes()['modified'], ['result.json'])

    @unittest.skipUnless(hasattr(os, 'symlink'), 'symlinks unavailable')
    def test_symlinked_evidence_is_refused(self):
        (self.root / 'link').symlink_to(self.root / 'result.json')
        with self.assertRaises(kit.BoundaryError):
            self.manifest.changes()


class JobIsolationReviewTests(unittest.TestCase):
    """AH-006: a rendered Kubernetes Job is non-root, credential-free and default-deny."""

    NS = 'synthetic-agent'

    def manifest(self, egress: str = 'none') -> list[dict]:
        labels = {'app': 'agent', 'egress': egress}
        job = {'kind': 'Job', 'metadata': {'name': 'synthetic-job', 'namespace': self.NS},
               'spec': {'template': {'metadata': {'labels': labels}, 'spec': {
                   'automountServiceAccountToken': False,
                   'securityContext': {'runAsNonRoot': True, 'runAsUser': 65532},
                   'containers': [{'name': 'agent', 'image': 'synthetic:1',
                                   'env': [{'name': 'WORKER_URL', 'value': 'http://192.0.2.10:8080/v1'}],
                                   'securityContext': {'allowPrivilegeEscalation': False,
                                                       'readOnlyRootFilesystem': True,
                                                       'capabilities': {'drop': ['ALL']}}}],
                   'volumes': [{'name': 'scratch', 'emptyDir': {}}]}}}}
        deny = {'kind': 'NetworkPolicy', 'metadata': {'name': 'default-deny', 'namespace': self.NS},
                'spec': {'podSelector': {'matchLabels': {'app': 'agent'}}, 'policyTypes': ['Ingress', 'Egress']}}
        items = [deny, job]
        if egress == 'worker':
            items.insert(1, {'kind': 'NetworkPolicy', 'metadata': {'name': 'worker', 'namespace': self.NS},
                             'spec': {'podSelector': {'matchLabels': {'app': 'agent', 'egress': 'worker'}},
                                      'policyTypes': ['Egress'],
                                      'egress': [{'to': [{'ipBlock': {'cidr': '192.0.2.10/32'}}],
                                                  'ports': [{'protocol': 'TCP', 'port': 8080}]}]}})
        return items

    @staticmethod
    def pod(items):
        return next(item for item in items if item['kind'] == 'Job')['spec']['template']['spec']

    def test_reference_offline_job_passes(self):
        self.assertEqual(kit.review_job_isolation(self.manifest()), [])

    def test_reference_worker_job_passes_only_when_egress_is_expected(self):
        items = self.manifest('worker')
        self.assertEqual(kit.review_job_isolation(items, offline=False), [])
        self.assertIn('synthetic-job: OFFLINE_JOB_HAS_EGRESS', kit.review_job_isolation(items, offline=True))

    def test_missing_default_deny_is_reported(self):
        items = [item for item in self.manifest() if item['kind'] != 'NetworkPolicy']
        self.assertIn('synthetic-job: NO_DEFAULT_DENY_POLICY', kit.review_job_isolation(items))

    def test_default_deny_in_other_namespace_does_not_count(self):
        items = self.manifest()
        items[0]['metadata']['namespace'] = 'elsewhere'
        self.assertIn('synthetic-job: NO_DEFAULT_DENY_POLICY', kit.review_job_isolation(items))

    def test_broad_egress_is_reported(self):
        for peer in ({'ipBlock': {'cidr': '0.0.0.0/0'}}, {'ipBlock': {'cidr': '192.0.2.0/24'}},
                     {'namespaceSelector': {}}):
            items = self.manifest('worker')
            items[1]['spec']['egress'][0]['to'] = [peer]
            with self.subTest(peer=peer):
                self.assertIn('synthetic-job: BROAD_EGRESS_RULE', kit.review_job_isolation(items, offline=False))
        items = self.manifest('worker')
        del items[1]['spec']['egress'][0]['ports']
        self.assertIn('synthetic-job: BROAD_EGRESS_RULE', kit.review_job_isolation(items, offline=False))

    def test_each_weakened_pod_setting_is_reported(self):
        cases = {
            'SERVICE_ACCOUNT_TOKEN_MOUNTED': lambda pod: pod.pop('automountServiceAccountToken'),
            'HOST_NAMESPACE_hostNetwork': lambda pod: pod.update(hostNetwork=True),
            'HOST_PATH_VOLUME': lambda pod: pod['volumes'].append({'name': 'h', 'hostPath': {'path': '/'}}),
            'NOT_NON_ROOT': lambda pod: pod['securityContext'].pop('runAsNonRoot'),
            'PRIVILEGE_ESCALATION_ALLOWED':
                lambda pod: pod['containers'][0]['securityContext'].pop('allowPrivilegeEscalation'),
            'CAPABILITIES_NOT_DROPPED': lambda pod: pod['containers'][0]['securityContext'].pop('capabilities'),
            'WRITABLE_ROOT_FILESYSTEM':
                lambda pod: pod['containers'][0]['securityContext'].update(readOnlyRootFilesystem=False),
            'CREDENTIAL_INJECTION': lambda pod: pod['containers'][0]['env'].append(
                {'name': 'PROVIDER_TOKEN', 'valueFrom': {'secretKeyRef': {'name': 's', 'key': 'k'}}}),
        }
        for code, weaken in cases.items():
            items = copy.deepcopy(self.manifest())
            weaken(self.pod(items))
            with self.subTest(code=code):
                self.assertIn('synthetic-job: ' + code, kit.review_job_isolation(items))

    def test_manifest_without_job_is_reported(self):
        self.assertEqual(kit.review_job_isolation([]), ['NO_JOB'])


if __name__ == '__main__':
    unittest.main()
