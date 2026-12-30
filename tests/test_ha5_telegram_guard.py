"""Synthetic-only tests for the owner terminal, the native admission boundary and receipts."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from multiprocessing import get_context
import os
from pathlib import Path
import secrets
import sqlite3
import tempfile
from types import SimpleNamespace as Record
import unittest
from unittest.mock import Mock, patch

from scripts.ha2.budget import Denied
from scripts.ha5 import delivery as d, owner, telegram as tg
from scripts.ha5.journal import Journal, owner_journal

BOT = tg.BOT_ID
USER = tg.OWNER.recipient
SLOT = "2030-01-01T10:27:00+03:00"


@unittest.skipUnless(os.name == "posix", "POSIX Gateway terminal")
class Terminal(unittest.TestCase):
    def test_pipe_never_falls_back_to_echoing_input(self):
        reader, writer = os.pipe()
        try:
            with self.assertRaisesRegex(Denied, "private_terminal_required"):
                owner.Console(reader)
        finally:
            os.close(reader)
            os.close(writer)

    def test_secret_is_not_echoed_and_terminal_flags_are_restored(self):
        import pty
        import termios

        master, fd = pty.openpty()
        try:
            terminal = owner.Console(fd)
            original = termios.tcgetattr(fd)
            secret = BOT + ":" + secrets.token_urlsafe(27)
            with ThreadPoolExecutor(1) as pool:
                result = pool.submit(terminal.token, BOT)
                self.assertIn(b"AUTH", os.read(master, 2048))
                os.write(master, b"AUTH\n")
                os.read(master, 2048)
                self.assertFalse(termios.tcgetattr(fd)[3] & termios.ECHO)
                os.write(master, (secret + "\n").encode())
                self.assertTrue(result.result(timeout=3) == secret)
                os.write(fd, b"end\n")
                self.assertEqual(os.read(master, 2048).strip(), b"end")
            self.assertEqual(termios.tcgetattr(fd), original)
            with self.assertRaisesRegex(Denied, "expired"):
                terminal.ask("timeout", timeout=.001)
            self.assertEqual(termios.tcgetattr(fd), original)
            self.assertFalse(os.get_inheritable(fd))
        finally:
            os.close(fd)
            os.close(master)

    def test_gateway_error_still_scans_credentials_and_keeps_original_failure(self):
        from collections import Counter
        from contextlib import contextmanager
        from scripts.ha5 import transport

        @contextmanager
        def failing(*args, **kwargs):
            if at_start:
                raise RuntimeError("interrupted_start")
            yield "ready"

        for at_start, marker in ((True, "token"), (False, "challenge")):
            with self.subTest(at_start=at_start), tempfile.TemporaryDirectory() as tmp:
                folder = Path(tmp)
                peer = Record(token=secrets.token_urlsafe(27), challenge=secrets.token_urlsafe(24),
                              calls=Counter())
                (folder / "test.log").write_text(getattr(peer, marker))
                with patch.object(transport, "gateway", failing), patch.object(transport, "HOME", folder), \
                        patch.object(transport, "owner_journal", return_value=Journal(folder)), \
                        self.assertRaises(ValueError) as caught:
                    with transport.private_gateway({}, [], peer):
                        raise RuntimeError("interrupted_run")
                self.assertEqual(str(caught.exception), "token_on_disk" if at_start else "code_on_disk")
                self.assertEqual(str(caught.exception.__context__),
                                 "interrupted_start" if at_start else "interrupted_run")

    def test_declined_wrong_bot_and_malformed_input_fail_without_diagnostics(self):
        for inputs, reason in ((["no"], "authorization_declined"),
                               (["AUTH", "9:" + "x" * 36], "invalid_credential"),
                               (["AUTH", BOT + ":bad"], "invalid_credential")):
            with self.assertRaises(Denied) as caught:
                owner.Console.token(Mock(ask=Mock(side_effect=inputs)), BOT)
            self.assertEqual(str(caught.exception), reason)


class Pairing(unittest.TestCase):
    def test_bot_identity_webhook_and_queue_are_checked_before_polling(self):
        me = dict(id=int(BOT), username=tg.BOT_NAME, is_bot=True)
        status = dict(url="", pending_update_count=0)
        owner.preflight(Record(**me), Record(**status), BOT, tg.BOT_NAME)
        for change in (dict(id=123), dict(username="another"), dict(is_bot=False)):
            with self.assertRaises(Denied):
                owner.preflight(Record(**(me | change)), Record(**status), BOT, tg.BOT_NAME)
        for change in (dict(url="nonempty"), dict(pending_update_count=1), dict(pending_update_count=False)):
            with self.assertRaises(Denied):
                owner.preflight(Record(**me), Record(**(status | change)), BOT, tg.BOT_NAME)

    def start(self, answer="CONFIRM " + USER):
        console = Mock(fd=10, ask=Mock(side_effect=["BIND", answer]))
        session = owner.Pairing(console, BOT, expected=USER)
        with patch.object(owner.os, "write"):
            session.begin()
        direct = Record(from_user=Record(id=int(USER), is_bot=False), chat=Record(id=int(USER), type="private"),
                        text=session.code, date=datetime.now(timezone.utc), entities=[])
        return session, direct

    def test_pairing_code_and_bot_credential_cannot_later_become_a_model_prompt(self):
        session, direct = self.start()
        self.assertEqual(session.accept(direct), USER)
        for text in ("Код " + direct.text, BOT + ":" + secrets.token_urlsafe(27)):
            with self.assertRaisesRegex(Denied, "sensitive_message"):
                tg.private_text(Record(**(vars(direct) | {"text": text})), tg.OWNER)

    def test_confirmation_after_deadline_is_refused(self):
        session, direct = self.start()
        with patch.object(owner.time, "monotonic", side_effect=[session.expires - 2, session.expires - 1,
                                                                session.expires]):
            with self.assertRaisesRegex(Denied, "binding_declined"):
                session.accept(direct)
        self.assertIsNone(session.code)

    def test_exact_local_confirmation_consumes_the_code_even_on_cancel(self):
        for answer in ("CONFIRM 41002", "", "yes", "CONFIRM " + USER):
            session, message = self.start(answer)
            if answer == "CONFIRM " + USER:
                self.assertEqual(session.accept(message), USER)
            else:
                with self.assertRaisesRegex(Denied, "binding_declined"):
                    session.accept(message)
            with self.assertRaises(Denied):
                session.accept(message)
            self.assertEqual(session.console.ask.call_count, 2)

    def test_invalid_or_expired_message_never_opens_the_confirmation_prompt(self):
        session, direct = self.start()
        for change in (dict(text="/start"), dict(text="wrong"), dict(forward_origin=True),
                       dict(date=datetime.fromtimestamp(10, timezone.utc)),
                       dict(chat=Record(id=41002, type="private")), dict(chat=Record(id=int(USER), type="group")),
                       dict(from_user=Record(id=int(USER), is_bot=True))):
            with self.assertRaises(Denied):
                session.accept(Record(**(vars(direct) | change)))
        with patch.object(owner.time, "monotonic", return_value=session.expires), self.assertRaises(Denied):
            session.accept(direct)
        self.assertEqual(session.console.ask.call_count, 1)


def crash_at_handoff(approval):
    def sent_without_ack(_):
        os._exit(79)  # Only the disposable spawned child. No Python cleanup or SQLite close.

    d.deliver(owner_journal(), approval, SLOT, lambda: None, sent_without_ack)


@unittest.skipUnless(os.name == "posix", "POSIX Gateway state directory")
class PrivateJournal(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.book = Journal(self.root)
        self.book.bind(BOT, USER)
        self.revision = self.book.binding(BOT, USER)
        self.approval = d.Approval("fixed", USER, SLOT, self.revision)
        d.provision(self.book, self.approval)

    def test_only_the_same_bot_and_recipient_can_resume_and_revocation_survives_restart(self):
        self.assertEqual(self.book.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(Journal(self.root).binding(BOT, USER), self.revision)
        for bot, user in (("9", USER), (BOT, "41002")):
            with self.assertRaisesRegex(Denied, "unbound"):
                self.book.binding(bot, user)
        self.book.revoke(self.revision)
        with self.assertRaises(Denied):
            Journal(self.root).binding(BOT, USER)
        with self.assertRaisesRegex(Denied, "unbound"):
            d.check_slot(Journal(self.root), self.approval, SLOT)
        with self.assertRaises(FileExistsError):
            Journal(self.root).bind(BOT, USER)

    def test_missing_corrupt_or_unprotected_journal_does_not_reset(self):
        path = self.book.path
        path.chmod(0o644)
        with self.assertRaises(Denied):
            self.book.binding(BOT, USER)
        path.chmod(0o600)
        self.root.chmod(0o755)
        with self.assertRaises(Denied):
            self.book.binding(BOT, USER)
        self.root.chmod(0o700)
        path.write_bytes(b"corrupt")
        with self.assertRaises(sqlite3.DatabaseError):
            self.book.binding(BOT, USER)
        path.unlink()
        with self.assertRaises(FileNotFoundError):
            self.book.binding(BOT, USER)
        self.assertFalse(path.exists())

    def test_links_do_not_redirect_receipts(self):
        saved = self.root / "other"
        self.book.path.rename(saved)
        self.book.path.symlink_to(saved)
        with self.assertRaises(Denied):
            self.book.binding(BOT, USER)
        self.book.path.unlink()
        os.link(saved, self.book.path)
        with self.assertRaises(Denied):
            self.book.binding(BOT, USER)

    def test_no_implicit_directory_or_fresh_database_after_process_death(self):
        for unsafe in ("", "relative"):
            with patch.dict(os.environ, HA5_STATE_DIRECTORY=unsafe), self.assertRaises(Denied):
                owner_journal()
        with patch.dict(os.environ, HERMES_HOME=str(self.root), HA5_STATE_DIRECTORY=str(self.root)), \
                self.assertRaises(Denied):
            owner_journal()
        with patch.dict(os.environ, HA5_STATE_DIRECTORY=str(self.root)):
            child = get_context("spawn").Process(target=crash_at_handoff, args=(self.approval,))
            child.start()
            child.join(15)
            if child.is_alive():
                child.terminate()
                child.join(5)
                self.fail("spawned handoff timed out")
            self.assertEqual(child.exitcode, 79)
            recovered = owner_journal()
        send = Mock()
        with self.assertRaisesRegex(Denied, d.UNKNOWN):
            d.deliver(recovered, self.approval, SLOT, lambda: None, send)
        send.assert_not_called()
        with recovered.transaction(read=True) as db:
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
            self.assertEqual(db.execute("SELECT status,message_id FROM deliveries").fetchall(), [(d.UNKNOWN, None)])

    def test_positive_receipt_is_durable_and_racing_claims_have_only_one_winner(self):
        send = Mock(return_value=Record(chat=Record(id=int(USER)), message_id=37))

        def attempt(_):
            try:
                d.deliver(Journal(self.root), self.approval, SLOT, lambda: None, send)
                return True
            except Denied as exc:
                self.assertIn(str(exc), (d.UNKNOWN, "duplicate_slot"))
                return False

        with ThreadPoolExecutor(4) as pool:
            self.assertEqual(sum(pool.map(attempt, range(4))), 1)
        send.assert_called_once_with(USER)
        with Journal(self.root).transaction(read=True) as db:
            self.assertEqual(db.execute("SELECT status,message_id FROM deliveries").fetchall(), [("sent", 37)])

    def test_lost_ack_survives_cold_reopen_and_needs_manual_reconciliation(self):
        send = Mock(side_effect=TimeoutError)
        with self.assertRaises(TimeoutError):
            d.deliver(self.book, self.approval, SLOT, lambda: None, send)
        recovered = Journal(self.root)
        with self.assertRaisesRegex(Denied, d.UNKNOWN):
            d.deliver(recovered, self.approval, SLOT, lambda: None, send)
        with self.assertRaises(Denied):
            d.reconcile(recovered, SLOT, verified=False, owner_confirmed=True)
        d.reconcile(recovered, SLOT, verified=True, owner_confirmed=True)
        with self.assertRaisesRegex(Denied, "duplicate_slot"):
            d.check_slot(Journal(self.root), self.approval, SLOT)
        send.assert_called_once_with(USER)
