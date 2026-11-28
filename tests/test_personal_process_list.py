import os
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from device_fabric import personal_process_list as processes


class ProcessListTests(unittest.TestCase):
    def test_linux_parser_returns_names_and_usage_without_command_lines(self):
        data = '  12 python worker 1.2 3.4\n  9 kernel 0.0 0.0\n invalid\n'
        self.assertEqual(processes._parse_linux(data), [(12, 'python worker', '1.2', '3.4%'),
                                                        (9, 'kernel', '0.0', '0.0%')])

    def test_windows_csv_handles_commas_and_reports_cpu_unavailable(self):
        data = '"App name.exe","123","Console","1","12,345 K"\r\n'
        self.assertEqual(processes._parse_windows(data), [(123, 'App name.exe', 'n/a', '12,345 K')])

    def test_unexpected_arguments_never_start_a_process(self):
        with patch.object(processes.subprocess, 'run') as run:
            self.assertTrue(processes.list_processes({'command': 'anything'})['isError'])
        run.assert_not_called()

    def test_fixed_command_has_timeout_and_windows_never_shows_console(self):
        output = (b'"app.exe","123","Console","1","12 K"\r\n' if os.name == 'nt'
                  else b'123 app 1.2 3.4\n')
        with patch.object(processes.subprocess, 'run', return_value=SimpleNamespace(stdout=output)) as run:
            result = processes.list_processes({})
        self.assertFalse(result['isError'])
        self.assertIn('PID: 123, Command: app', result['content'][0]['text'])
        args, kwargs = run.call_args
        self.assertEqual(kwargs['timeout'], 8)
        self.assertNotIn('shell', kwargs)
        if os.name == 'nt':
            self.assertEqual(kwargs['creationflags'], subprocess.CREATE_NO_WINDOW)
            self.assertTrue(args[0][0].lower().endswith('tasklist.exe'))
        else:
            self.assertEqual(args[0][0], '/usr/bin/ps')
            self.assertNotIn('args=', args[0])

    @unittest.skipUnless(os.name == 'nt', 'Windows OEM encoding')
    def test_windows_uses_oem_encoding_for_localized_tasklist_output(self):
        output = '"app.exe","123","Console","1","123 КБ"\r\n'.encode('oem')
        with patch.object(processes.subprocess, 'run', return_value=SimpleNamespace(stdout=output)):
            result = processes.list_processes({})
        self.assertFalse(result['isError'])
        self.assertIn('Memory: 123 КБ', result['content'][0]['text'])

    def test_failures_are_sanitized(self):
        with patch.object(processes.subprocess, 'run', side_effect=OSError('sensitive fixture')):
            result = processes.list_processes({})
        self.assertTrue(result['isError'])
        self.assertEqual(result['content'][0]['text'], 'H454_PROCESS_LIST_UNAVAILABLE')


if __name__ == '__main__':
    unittest.main()
