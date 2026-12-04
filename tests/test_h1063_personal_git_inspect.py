"""Read-only personal Git metadata without disclosing configuration."""
from __future__ import annotations

import base64
import json
import io
import gzip
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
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
            candidates = (r'C:\Program Files\Git\mingw64\bin\git.exe', r'C:\Program Files\Git\bin\git.exe',
                          r'C:\Program Files\Git\cmd\git.exe') if os.name == 'nt' else ('/usr/bin/git',)
            expected_git = next(path for path in candidates if os.path.isfile(path))
            self.assertEqual(popen.call_args.args[0][0], expected_git)
            self.assertEqual(env['GIT_CONFIG_COUNT'],'1')
            self.assertEqual(env['GIT_CONFIG_VALUE_0'],str(self.root))
            self.assertNotIn('GIT_DIR',env)
        base['GIT_CONFIG_KEY_1']='include.path'
        with patch.dict(os.environ,base,clear=True), patch('subprocess.Popen',return_value=FakeChild()) as popen:
            self.assertEqual(_git(self.root,'rev-parse','HEAD'),'fixture')
            self.assertNotIn('GIT_CONFIG_COUNT',popen.call_args.kwargs['env'])

    if os.name != 'nt':  # Registered only where the Linux probe can run.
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

    if os.name == 'nt':  # Windows CI runs these against system executables.
        def test_windows_system_git_can_read_synthetic_repository(self):
            candidates = (r'C:\Program Files\Git\mingw64\bin\git.exe', r'C:\Program Files\Git\bin\git.exe',
                          r'C:\Program Files\Git\cmd\git.exe')
            present = [path for path in candidates if os.path.isfile(path)]
            self.assertTrue(present,'No Git executable in the fixed Program Files allowlist')
            result=subprocess.run([present[0],'-c','core.fsmonitor=false','-c','core.hooksPath=NUL',
                                   '-C',str(self.root),'rev-parse','--show-toplevel'],env=self.env,
                                  capture_output=True,timeout=5,creationflags=subprocess.CREATE_NO_WINDOW)
            category='dubious_ownership' if b'dubious ownership' in result.stderr.lower() else 'other'
            self.assertEqual(result.returncode,0,'Fixed system Git failed; category='+category)
            self.assertEqual(os.path.normcase(os.path.normpath(result.stdout.decode().strip())),
                             os.path.normcase(str(self.root)))

        def windows_command(self, root_path, source_override=None):
            executable = Path(r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe')
            if not executable.is_file():
                self.skipTest('system PowerShell unavailable')
            script = Path(__file__).resolve().parents[1] / 'scripts/h1063_personal_git_windows.ps1'
            source_bytes=script.read_bytes() if source_override is None else source_override
            payload = base64.b64encode(gzip.compress(source_bytes,compresslevel=9,mtime=0)).decode('ascii')
            root = base64.b64encode(str(root_path).encode('utf-8')).decode('ascii')
            source = (f"$b=[Convert]::FromBase64String('{payload}');$m=New-Object IO.MemoryStream(,$b);"
                      "$g=New-Object IO.Compression.GZipStream($m,[IO.Compression.CompressionMode]::Decompress);"
                      f"$r=New-Object IO.StreamReader($g,[Text.Encoding]::UTF8);& ([ScriptBlock]::Create($r.ReadToEnd())) '{root}'")
            command = f'"{executable}" -NoLogo -NoProfile -NonInteractive -Command "{source}"'
            self.assertLessEqual(len(command),4096)
            return command

        def windows_probe(self, root_path, source_override=None):
            command=self.windows_command(root_path,source_override)
            env={**self.env,'PATH':str(root_path)+os.pathsep+self.env.get('PATH','')}
            run = subprocess.run(command,shell=True,capture_output=True,text=True,timeout=25,env=env,cwd=root_path)
            self.assertEqual(run.returncode,0,run.stderr)
            marker, payload = run.stdout.strip().split('=',1)
            self.assertEqual(marker,'H1063_GIT_METADATA')
            return json.loads(base64.b64decode(payload)),run

        def test_windows_probe_uses_system_executables_and_redacts_origin(self):
            self.git('remote','add','origin','https://user:SECRET_FIXTURE@github.com/example/project.git')
            root_path=self.root.rename(self.root.parent / 'project & space')
            (root_path/'git.exe').write_bytes(b'NOT_AN_EXECUTABLE')
            (root_path/'powershell.exe').write_bytes(b'NOT_AN_EXECUTABLE')
            data,run=self.windows_probe(root_path)
            self.assertEqual(data['status'],'observed')
            self.assertEqual(data['branch'],'main')
            self.assertIsNone(data['origin'])
            self.assertNotIn('SECRET_FIXTURE',run.stdout+run.stderr)

        def test_windows_probe_reports_public_origin_and_detached_head(self):
            self.git('remote','add','origin','https://github.com/example/project.git')
            self.git('checkout','--detach')
            expected=self.git('rev-parse','HEAD')
            data,_=self.windows_probe(self.root)
            self.assertEqual(data['status'],'observed')
            self.assertEqual(data['head'],expected)
            self.assertIsNone(data['branch'])
            self.assertTrue(data['detached'])
            self.assertEqual(data['origin'],'https://github.com/example/project.git')

        def test_windows_probe_refuses_oversized_git_output(self):
            self.git('remote','add','origin','https://example.invalid/'+'SYNTHETIC_SECRET_'*300)
            data,run=self.windows_probe(self.root)
            self.assertEqual(data,{'schema':1,'status':'unavailable'})
            self.assertNotIn('SYNTHETIC_SECRET_',run.stdout+run.stderr)

        def test_windows_probe_uses_fixed_fallback_if_direct_git_is_missing(self):
            self.git('remote','add','origin','https://github.com/example/project.git')
            script = Path(__file__).resolve().parents[1] / 'scripts/h1063_personal_git_windows.ps1'
            original=b'C:\\Program Files\\Git\\mingw64\\bin\\git.exe'
            replacement=b'C:\\Program Files\\Git\\h1063-missing\\git.exe'
            source=script.read_bytes()
            self.assertEqual(source.count(original),1)
            data,_=self.windows_probe(self.root,source.replace(original,replacement,1))
            self.assertEqual(data['status'],'observed')
            self.assertEqual(data['origin'],'https://github.com/example/project.git')

        if os.environ.get('H1063_SYNTHETIC_PSEC') == '1':  # Explicit synthetic PSEC run.
            def test_windows_probe_in_synthetic_psec(self):
                from device_fabric.windows_personal_psec_terminal import SyntheticPsecTerminal
                fixture=tempfile.TemporaryDirectory(prefix='h454-psec-synthetic-')
                base=Path(fixture.name).resolve()
                self.assertEqual(base.parent,Path(tempfile.gettempdir()).resolve())
                self.assertTrue(base.name.startswith('h454-psec-synthetic-'))
                self.addCleanup(fixture.cleanup)
                root=base/'project'; root.mkdir()
                git_root=Path(r'C:\Program Files\Git').resolve(strict=True)
                def git(*args):
                    return subprocess.run([str(git_root/'cmd/git.exe'),'-C',str(root),*args],
                        env=self.env,capture_output=True,check=True,timeout=10,creationflags=subprocess.CREATE_NO_WINDOW)
                git('init','-b','main')
                (root/'fixture.txt').write_text('SYNTHETIC',encoding='utf-8')
                git('add','fixture.txt')
                git('-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-m','fixture')
                git('remote','add','origin','https://github.com/example/project.git')
                expected=git('rev-parse','HEAD').stdout.decode().strip()
                class FixtureTerminal(SyntheticPsecTerminal):
                    def _validate_paths(self, path, writable, readonly):
                        super()._validate_paths(path,writable,())
                        if readonly != (str(git_root),): raise ValueError()
                    def _environment_variables(self):
                        env=super()._environment_variables()
                        env.update({'GIT_CONFIG_COUNT':'1','GIT_CONFIG_KEY_0':'safe.directory',
                                    'GIT_CONFIG_VALUE_0':str(root).replace('\\','/')})
                        return env
                terminal=FixtureTerminal(str(root),command=self.windows_command(root),readonly=(str(git_root),))
                try:
                    out=bytearray(); deadline=time.monotonic()+25
                    while time.monotonic()<deadline:
                        out.extend(terminal.read())
                        status=terminal.poll()
                        if status is not None:
                            out.extend(terminal.read())
                            break
                        time.sleep(.05)
                    else: self.fail('synthetic PSEC probe timed out')
                    self.assertEqual(status,0)
                    lines=out.decode('utf-8',errors='strict').splitlines()
                    markers=[line.split('=',1)[1] for line in lines if line.startswith('H1063_GIT_METADATA=')]
                    self.assertEqual(len(markers),1)
                    data=json.loads(base64.b64decode(markers[0]))
                    self.assertEqual(data['status'],'observed')
                    self.assertEqual(data['head'],expected)
                    self.assertEqual(data['origin'],'https://github.com/example/project.git')
                finally:
                    terminal.close()


if __name__ == '__main__':
    unittest.main()
