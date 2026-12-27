import unittest
from pathlib import Path


class CalendarInstall(unittest.TestCase):
    def test_calendar_is_the_only_launch_source(self):
        deploy = Path(__file__).resolve().parents[1] / "deploy"
        script = (deploy / "install-h01-ops-agent.sh").read_text()
        timer = (deploy / "hermes-h01-ops-agent.timer").read_text()
        service = (deploy / "hermes-h01-ops-agent.service").read_text()
        self.assertIn('systemctl enable --now "$TIMER"', script)
        self.assertNotRegex(script, r"(?m)^systemctl .*start .*SERVICE")
        self.assertNotIn("reset-failed", script)
        self.assertIn("StartLimitBurst=2", service)
        self.assertIn("OnCalendar=", timer)
        self.assertIn("Persistent=false", timer)
