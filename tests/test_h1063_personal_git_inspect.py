"""Read-only personal Git metadata without disclosing configuration."""
from __future__ import annotations

import base64
import json
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zlib

from scripts.h1063_personal_git_inspect import _git, inspect, ProbeDenied


@unittest.skipUnless(shutil.which('git'), 'git unavailable')
class PersonalGitInspectionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='h1063-git-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve() / 'project'
        self.root.mkdir()
        self.env = {key:value for key,value in os.environ.items() if not key.upper().startswith('GIT_')}
        self.env.update({'GIT_CONFIG_NOSYSTEM':'1', 'GIT_CONFIG_GLOBAL':os.devnull,
                         'GIT_TERMINAL_PROMPT':'0', 'GIT_OPTIONAL_LOCKS':'0'})
        self.git('init', '-b', 'main')
        (self.root / 'fixture.txt').write_text('SYNTHETIC', encoding='utf-8')
        self.git('add', 'fixture.txt')
        self.git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                 'commit', '-m', 'fixture')

    def git(self, *args):
        return subprocess.run(['git', '-C', str(self.root), *args], env=self.env,
            capture_output=True, check=True, timeout=10).stdout.decode('utf-8').strip()

    def test_observes_public_origin_branch_and_head_without_changing_files(self):
        self.git('remote', 'add', 'origin', 'https://github.com/example/project.git')
        expected_head = self.git('rev-parse', 'HEAD')
        before = self.git('status', '--porcelain')
        result = inspect(str(self.root))
        self.assertEqual(result, {'schema':1,'status':'observed','head':expected_head,
            'branch':'main','detached':False,'origin':'https://github.com/example/project.git',
            'origin_status':'public_https'})
        self.assertEqual(self.git('status', '--porcelain'), before)

    def test_credential_bearing_origin_is_never_returned(self):
        self.git('remote', 'add', 'origin', 'https://user:SECRET_FIXTURE@github.com/example/project.git')
        result = inspect(str(self.root))
        self.assertEqual(result['status'], 'observed')
        self.assertIsNone(result['origin'])
        self.assertEqual(result['origin_status'], 'redacted_or_absent')
        self.assertNotIn('SECRET_FIXTURE', json.dumps(result))

    def test_detached_head_and_missing_origin_are_explicit(self):
        self.git('checkout', '--detach')
        result = inspect(str(self.root))
        self.assertEqual(result['status'], 'observed')
        self.assertTrue(result['detached'])
        self.assertIsNone(result['branch'])
        self.assertIsNone(result['origin'])

    def test_nested_or_missing_root_is_unavailable(self):
        nested = self.root / 'nested'
        nested.mkdir()
        self.assertEqual(inspect(str(nested)), {'schema':1,'status':'unavailable'})
        self.assertEqual(inspect(str(self.root / 'missing')), {'schema':1,'status':'unavailable'})

    def test_cli_returns_only_bounded_marker(self):
        helper = Path(__file__).resolve().parents[1] / 'scripts/h1063_personal_git_inspect.py'
        encoded = base64.b64encode(str(self.root).encode()).decode('ascii')
        result = subprocess.run([sys.executable, '-I', str(helper), encoded],
                                capture_output=True, text=True, timeout=15, env=self.env)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr, '')
        marker, payload = result.stdout.strip().split('=', 1)
        self.assertEqual(marker, 'H1063_GIT_METADATA')
        self.assertEqual(json.loads(base64.b64decode(payload))['status'], 'observed')

    def test_compressed_relay_command_is_bounded_and_handles_shell_characters(self):
        root = self.root.rename(self.root.parent / 'project & space')
        helper = Path(__file__).resolve().parents[1] / 'scripts/h1063_personal_git_inspect.py'
        code = base64.b64encode(zlib.compress(helper.read_bytes(),9)).decode('ascii')
        encoded = base64.b64encode(str(root).encode('utf-8')).decode('ascii')
        source = f"import base64,zlib;exec(compile(zlib.decompress(base64.b64decode('{code}')),'h1063','exec'))"
        interpreter = f'"{sys.executable}"' if os.name == 'nt' else '/usr/bin/python3'
        command = f"{interpreter} -I -c \"{source}\" {encoded}"
        self.assertLessEqual(len(command), 4096)
        self.assertNotIn('project & space', command)
        result = subprocess.run(command, shell=True, capture_output=True, text=True, timeout=15, env=self.env)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr, '')
        marker, payload = result.stdout.strip().split('=',1)
        self.assertEqual(marker,'H1063_GIT_METADATA')
        self.assertEqual(json.loads(base64.b64decode(payload))['status'],'observed')

    def test_forwards_only_existing_safe_directory_for_selected_root(self):
        class FakeChild:
            def __init__(self):
                self.stdout = io.BytesIO(b'fixture\n')
                self.returncode = 0
            def wait(self, timeout): return 0
            def poll(self): return 0
        base = {'PATH':os.environ.get('PATH',''), 'GIT_CONFIG_COUNT':'2',
                'GIT_CONFIG_KEY_0':'safe.directory', 'GIT_CONFIG_VALUE_0':str(self.root),
                'GIT_CONFIG_KEY_1':'safe.directory', 'GIT_CONFIG_VALUE_1':str(self.root.parent),
                'GIT_DIR':'SECRET_FIXTURE'}
        with patch.dict(os.environ,base,clear=True), patch('subprocess.Popen',return_value=FakeChild()) as popen:
            self.assertEqual(_git(self.root,'rev-parse','HEAD'),'fixture')
            env=popen.call_args.kwargs['env']
            expected_git = r'C:\Program Files\Git\cmd\git.exe' if os.name == 'nt' else '/usr/bin/git'
            self.assertEqual(popen.call_args.args[0][0], expected_git)
            self.assertEqual(env['GIT_CONFIG_COUNT'],'1')
            self.assertEqual(env['GIT_CONFIG_VALUE_0'],str(self.root))
            self.assertNotIn('GIT_DIR',env)
        base['GIT_CONFIG_KEY_1']='include.path'
        with patch.dict(os.environ,base,clear=True), patch('subprocess.Popen',return_value=FakeChild()) as popen:
            self.assertEqual(_git(self.root,'rev-parse','HEAD'),'fixture')
            self.assertNotIn('GIT_CONFIG_COUNT',popen.call_args.kwargs['env'])

    @unittest.skipIf(os.name == 'nt', 'Linux PATH search regression')
    def test_project_git_on_path_is_not_executed(self):
        marker = self.root / 'MUST_NOT_EXECUTE'
        fake = self.root / 'git'
        fake.write_text('#!/bin/sh\ntouch "' + str(marker) + '"\nexit 0\n',encoding='utf-8')
        fake.chmod(0o755)
        with patch.dict(os.environ,{'PATH':str(self.root) + os.pathsep + os.environ.get('PATH','')}):
            result = inspect(str(self.root))
        self.assertEqual(result['status'],'observed')
        self.assertFalse(marker.exists())

    def test_git_output_over_the_limit_is_refused(self):
        class FakeChild:
            stdout = io.BytesIO(b'X' * 4097)
            returncode = 0
            def wait(self, timeout): return 0
            def poll(self): return 0
        with patch('subprocess.Popen',return_value=FakeChild()):
            with self.assertRaises(ProbeDenied):
                _git(self.root,'rev-parse','HEAD')

    def test_head_changed_during_probe_is_not_reported_as_a_snapshot(self):
        with patch('scripts.h1063_personal_git_inspect._git',side_effect=[
                str(self.root),'a'*40,'main',None,'b'*40]):
            self.assertEqual(inspect(str(self.root)),{'schema':1,'status':'unavailable'})


if __name__ == '__main__':
    unittest.main()
