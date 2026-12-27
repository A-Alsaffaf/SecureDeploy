from django.contrib.auth import get_user_model
from rest_framework.test import APIClient, APITestCase, APITransactionTestCase
import dataclasses
import threading
from datetime import timedelta
import io
import json
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

User = get_user_model()

from django.contrib.auth import get_user_model
from celery.exceptions import SoftTimeLimitExceeded
from celery.signals import worker_ready
from django.core.management import call_command
from django.test import SimpleTestCase, TestCase, override_settings
from django.utils import timezone

from . import tasks, tool_runner
from .models import Finding, Project, Report, Scan, ScanRule
from .tasks import run_scan
from .ai import AIServiceError, generate_reply
from .scan_ai import finding_context, redact_secrets, summarize_scan
from django.core.cache import cache
from django.db import connection, transaction
from io import BytesIO
from urllib.error import HTTPError, URLError
from .workspace import UnsafeArchiveError, cleanup_workspace, extract_project_zip, workspace_path
import os
import shutil
from types import SimpleNamespace
from unittest import skipUnless

import requests
from django.conf import settings
from docker.errors import APIError, DockerException, ImageNotFound
from .finding_store import save_findings
from .media_files import delete_media_file
from .scoring import compute_score
from .parsers import parse_clamav, parse_semgrep, parse_trivy, parse_trufflehog
from .management.commands import sandbox_check
from django.core.management.base import CommandError
from unittest.mock import MagicMock
from .tool_runner import (
    ToolError,
    ToolRunResult,
    read_json_output,
    read_jsonl_output,
    read_text_output,
    run_tool,
    run_tool_container,
)

PW = 'S3cure-pass!'


class RedactionTests(SimpleTestCase):
    def test_secret_types(self):
        secrets = [
            "AKIA1234567890ABCDEF",
            "-----BEGIN RSA PRIVATE KEY-----\nabcdef123456\n-----END RSA PRIVATE KEY-----",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.signature",
            "aB3dE5gH7jK9mN2pQ4rS6tU8vW0xY1zA",
        ]
        for secret in secrets:
            with self.subTest(secret=secret[:4]):
                expected = secret[:4] + "*" * 16 if secret.startswith("AKIA") else "*" * len(secret)
                self.assertEqual(redact_secrets(secret), expected)

    def test_bearer_and_assignments(self):
        for prefix in ("Bearer ", "password=", "secret: ", "token=", "api_key="):
            with self.subTest(prefix=prefix):
                self.assertEqual(redact_secrets(prefix + "abcd12345678"), prefix + "************")

    def test_normal_text(self):
        text = "Missing security header at src/main.py:42. Severity low."
        self.assertEqual(redact_secrets(text), text)

    def test_short_and_quoted_credentials_are_fully_masked(self):
        for value in ("a", "ab", "abcd", "abcd12345678"):
            for label in ("password=", "secret=", "token=", "api_key=", "Bearer "):
                self.assertEqual(redact_secrets(label + value), label + "*" * len(value))
        self.assertEqual(redact_secrets('password="a b c"'), 'password="*****"')
        self.assertEqual(redact_secrets("token='short secret'"), "token='************'")
        self.assertEqual(redact_secrets('{"api_key": "ab"}'), '{"api_key": "**"}')
        self.assertEqual(redact_secrets("token=AKIA1234567890ABCDEF"), "token=" + "*" * 20)


class AIAssistantTests(APITestCase):
    def setUp(self):
        cache.clear()
        self.owner = User.objects.create_user("ai-owner")
        self.other = User.objects.create_user("ai-other")
        project = Project.objects.create(owner=self.owner, name="AI tests", description="")
        self.scan = Scan.objects.create(project=project)
        self.finding = Finding.objects.create(
            scan=self.scan, tool="sample", title="Example", severity="high",
            description="password=abcd12345678",
        )
        self.url = f"/api/findings/{self.finding.pk}/explain/"
        self.model = self.enterContext(patch("main_app.scan_ai.generate_reply", return_value="Explanation"))

    @patch("main_app.faq.generate_reply", return_value="FAQ answer")
    def test_public_faq(self, model):
        response = self.client.post("/api/ai/faq/", {"question": "What is SecureDeploy?"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, {"answer": "FAQ answer"})
        model.assert_called_once()

    @patch("main_app.faq.generate_reply")
    def test_invalid_faq_questions(self, model):
        for question in ("", " " , "x" * 1001):
            self.assertEqual(self.client.post("/api/ai/faq/", {"question": question}).status_code, 400)
        model.assert_not_called()

    @patch("main_app.faq.generate_reply", side_effect=AIServiceError())
    def test_faq_failure(self, model):
        self.assertEqual(self.client.post("/api/ai/faq/", {"question": "Help"}).status_code, 503)

    @patch("main_app.faq.generate_reply", return_value="FAQ answer")
    def test_faq_guest_rate_limit(self, model):
        for number in range(10):
            self.assertEqual(self.client.post("/api/ai/faq/", {"question": "Help"}).status_code, 200)
        self.assertEqual(self.client.post("/api/ai/faq/", {"question": "Help"}).status_code, 429)
        self.assertEqual(model.call_count, 10)
        self.assertEqual(self.client.post("/api/ai/faq/", {"question": "Help"},
                                         REMOTE_ADDR="192.0.2.2").status_code, 200)

    @patch("main_app.faq.generate_reply", return_value="FAQ answer")
    def test_faq_authenticated_limit_uses_user(self, model):
        from rest_framework_simplejwt.tokens import AccessToken
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {AccessToken.for_user(self.owner)}")
        for number in range(10):
            self.assertEqual(self.client.post("/api/ai/faq/", {"question": "Help"}).status_code, 200)
        self.assertEqual(self.client.post("/api/ai/faq/", {"question": "Help"},
                                         REMOTE_ADDR="192.0.2.2").status_code, 429)
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {AccessToken.for_user(self.other)}")
        self.assertEqual(self.client.post("/api/ai/faq/", {"question": "Help"}).status_code, 200)

    def test_explainer_rate_limit(self):
        self.client.force_authenticate(self.owner)
        for number in range(10):
            self.assertEqual(self.client.post(self.url, {}).status_code, 200)
        self.assertEqual(self.client.post(self.url, {}).status_code, 429)
        self.model.assert_called_once()

    def test_pdf_omits_empty_identifiers(self):
        from .reports import build_report_pdf, Paragraph
        with patch("main_app.reports.Paragraph", wraps=Paragraph) as paragraph:
            build_report_pdf(self.scan)
        text = " ".join(call.args[0] for call in paragraph.call_args_list)
        self.assertNotIn("CVE:", text)
        self.assertNotIn("CWE:", text)
        self.finding.cve = "CVE-2026-1234"
        self.finding.cwe = "CWE-79"
        self.finding.save()
        with patch("main_app.reports.Paragraph", wraps=Paragraph) as paragraph:
            build_report_pdf(self.scan)
        text = " ".join(call.args[0] for call in paragraph.call_args_list)
        self.assertIn("CVE: CVE-2026-1234", text)
        self.assertIn("CWE: CWE-79", text)

    def test_explainer_ownership(self):
        self.assertEqual(self.client.post(self.url, {}).status_code, 401)
        self.client.force_authenticate(self.other)
        self.assertEqual(self.client.post(self.url, {}).status_code, 404)
        self.model.assert_not_called()

    def test_explanation_cached_and_redacted(self):
        self.client.force_authenticate(self.owner)
        first = self.client.post(self.url, {})
        self.assertEqual(first.status_code, 200)
        self.assertEqual(first.data, {"finding_id": self.finding.pk, "answer": "Explanation"})
        self.assertEqual(self.client.post(self.url, {}).data, first.data)
        self.model.assert_called_once()
        context = json.loads(self.model.call_args.kwargs["message"])
        self.assertEqual(context["finding_data"]["description"], "password=************")
        self.finding.refresh_from_db()
        self.assertEqual(self.finding.description, "password=abcd12345678")
        self.assertEqual(self.finding.ai_explanation, "Explanation")

    def test_followup_preserves_saved_explanation(self):
        self.finding.ai_explanation = "Saved"
        self.finding.save()
        self.client.force_authenticate(self.owner)
        response = self.client.post(self.url, {"question": "How to fix?"})
        self.assertEqual(response.data["answer"], "Explanation")
        self.model.assert_called_once()
        self.finding.refresh_from_db()
        self.assertEqual(self.finding.ai_explanation, "Saved")

    def test_free_text_fields_are_redacted_without_changing_database(self):
        self.finding.title = "Bearer abcd12345678"
        self.finding.file = "api_key=abcd12345678"
        self.finding.rule_id = "token=abcd12345678"
        self.finding.cwes = ["secret=abcd12345678"]
        self.finding.save()
        context = finding_context(self.finding)
        self.assertNotIn("abcd12345678", json.dumps(context))
        self.finding.refresh_from_db()
        self.assertEqual(self.finding.title, "Bearer abcd12345678")

    def test_private_key_redacted_before_summary_truncation(self):
        self.finding.description = (
            "-----BEGIN PRIVATE KEY-----\n" + "sensitive" * 100 +
            "\n-----END PRIVATE KEY-----"
        )
        self.finding.save()
        summarize_scan(self.scan)
        context = json.loads(self.model.call_args.kwargs["message"])
        description = context["summarized_findings"][0]["description"]
        self.assertEqual(description, "*" * 500)

    def test_oversized_finding(self):
        self.finding.description = "normal text " * 2000
        self.finding.save()
        self.client.force_authenticate(self.owner)
        self.assertEqual(self.client.post(self.url, {}).status_code, 503)
        self.model.assert_not_called()

    def test_empty_summary(self):
        self.finding.delete()
        self.assertEqual(summarize_scan(self.scan), "")
        self.model.assert_not_called()

    def test_summary_counts_limit_order_redaction_and_reuse(self):
        for severity in ("info", "low", "medium", "high", "critical"):
            for number in range(7):
                Finding.objects.create(scan=self.scan, tool="sample", severity=severity,
                    title="token=abcd12345678", description="secret=abcd12345678")
        self.assertEqual(summarize_scan(self.scan), "Explanation")
        context = json.loads(self.model.call_args.kwargs["message"])
        self.assertEqual(context["total_findings"], 36)
        self.assertEqual(context["severity_counts"], {"info": 7, "low": 7, "medium": 7, "high": 8, "critical": 7})
        details = context["summarized_findings"]
        self.assertEqual(len(details), 30)
        ranks = ["critical", "high", "medium", "low", "info"]
        self.assertEqual([item["severity"] for item in details],
                         sorted([item["severity"] for item in details], key=ranks.index))
        self.assertNotIn("abcd12345678", self.model.call_args.kwargs["message"])
        fresh = Scan.objects.get(pk=self.scan.pk)
        self.assertEqual(summarize_scan(fresh), "Explanation")
        self.model.assert_called_once()

    def test_summary_failure_still_creates_report(self):
        self.scan.status = "completed"
        self.scan.save()
        self.enterContext(override_settings(MEDIA_ROOT=self.enterContext(TemporaryDirectory())))
        self.enterContext(patch("main_app.tasks.summarize_scan", side_effect=RuntimeError("unexpected")))
        with self.assertLogs("main_app.tasks", level="ERROR"):
            tasks.generate_scan_summary.run(self.scan.pk)
        report = Report.objects.get(scan=self.scan)
        with report.pdf_file.open("rb") as pdf:
            self.assertEqual(pdf.read(5), b"%PDF-")

    def test_summary_task_refreshes_existing_pdf(self):
        self.enterContext(override_settings(MEDIA_ROOT=self.enterContext(TemporaryDirectory())))
        self.scan.status = "completed"
        self.scan.save()
        with transaction.atomic():
            tasks.get_or_create_scan_report(self.scan)
        report = Report.objects.get(scan=self.scan)
        original_name = report.pdf_file.name
        tasks.generate_scan_summary.run(self.scan.pk)
        self.scan.refresh_from_db()
        report.refresh_from_db()
        self.assertEqual(self.scan.ai_summary, "Explanation")
        self.assertNotEqual(report.pdf_file.name, original_name)
        self.assertEqual(Report.objects.filter(scan=self.scan).count(), 1)
        self.assertTrue(report.pdf_file.storage.exists(report.pdf_file.name))

    def test_summary_task_skips_unfinished_scan(self):
        tasks.generate_scan_summary.run(self.scan.pk)
        self.model.assert_not_called()
        self.assertFalse(Report.objects.filter(scan=self.scan).exists())


class GeminiClientTests(SimpleTestCase):
    def setUp(self):
        self.enterContext(patch.dict("os.environ", {"GEMINI_API_KEY": "test-key"}))
        self.open = self.enterContext(patch("main_app.ai.urlopen"))
        self.sleep = self.enterContext(patch("main_app.ai.time.sleep"))

    def response(self, reason="STOP"):
        from unittest.mock import MagicMock
        response = MagicMock()
        response.__enter__.return_value = BytesIO(json.dumps({
            "candidates": [{"finishReason": reason, "content": {"parts": [{"text": "Reply"}]}}]
        }).encode())
        return response

    def reply(self):
        return generate_reply(model="test", instructions="Test", message="Hello")

    def test_transient_http_retry(self):
        for code in (429, 500, 503, 599):
            with self.subTest(code=code):
                self.open.reset_mock()
                self.sleep.reset_mock()
                self.open.side_effect = [HTTPError("url", code, "error", {}, None), self.response()]
                self.assertEqual(self.reply(), "Reply")
                self.assertEqual(self.open.call_count, 2)
                self.sleep.assert_called_once_with(1)
                self.assertTrue(all(call.kwargs["timeout"] == 30 for call in self.open.call_args_list))

    def test_other_http_errors_not_retried(self):
        for code in (400, 401, 403, 404):
            self.open.reset_mock()
            self.open.side_effect = HTTPError("url", code, "error", {}, None)
            with self.assertRaisesMessage(AIServiceError, f"Gemini returned HTTP {code}."):
                self.reply()
            self.open.assert_called_once()
        self.sleep.assert_not_called()

    def test_timeout_retry(self):
        for error in (TimeoutError(), URLError(TimeoutError())):
            self.open.side_effect = [error, self.response()]
            self.assertEqual(self.reply(), "Reply")

    def test_retry_exhaustion(self):
        self.open.side_effect = TimeoutError()
        with self.assertRaisesMessage(AIServiceError, "Could not read a response from Gemini."):
            self.reply()
        self.assertEqual(self.open.call_count, 2)

    def test_http_retry_exhaustion(self):
        self.open.side_effect = HTTPError("url", 503, "error", {}, None)
        with self.assertRaisesMessage(AIServiceError, "Gemini returned HTTP 503."):
            self.reply()
        self.assertEqual(self.open.call_count, 2)
        self.sleep.assert_called_once_with(1)

    def test_connection_error_not_retried(self):
        self.open.side_effect = URLError("connection refused")
        with self.assertRaises(AIServiceError):
            self.reply()
        self.open.assert_called_once()
        self.sleep.assert_not_called()

    def test_max_tokens_text(self):
        self.open.return_value = self.response("MAX_TOKENS")
        self.assertEqual(self.reply(), "Reply")

    def test_malformed_responses_raise_controlled_error(self):
        for payload in (
            {"candidates": None}, {"candidates": [None]},
            {"candidates": [{"finishReason": "STOP", "content": None}]},
            {"candidates": [{"finishReason": "STOP", "content": {"parts": [None]}}]},
            {"candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": 42}]}}]},
        ):
            from unittest.mock import MagicMock
            response = MagicMock()
            response.__enter__.return_value = BytesIO(json.dumps(payload).encode())
            self.open.return_value = response
            with self.subTest(payload=payload), self.assertRaises(AIServiceError):
                self.reply()


class AuthFlowTests(APITestCase):
    def test_signup_returns_tokens_and_hashes_password(self):
        res = self.client.post('/api/auth/signup/', {'username': 'ahmed', 'password': PW, 'password_confirm': PW})
        self.assertEqual(res.status_code, 201)
        self.assertIn('access', res.data)
        self.assertNotIn('password', res.data['user'])
        self.assertTrue(User.objects.get(username='ahmed').password.startswith('pbkdf2_'))

    def test_signup_rejects_mismatch_and_weak_password(self):
        res = self.client.post('/api/auth/signup/', {'username': 'a', 'password': PW, 'password_confirm': 'x'})
        self.assertEqual(res.status_code, 400)
        res = self.client.post('/api/auth/signup/', {'username': 'b', 'password': '123', 'password_confirm': '123'})
        self.assertEqual(res.status_code, 400)

    def test_dashboard_needs_token(self):
        self.assertEqual(self.client.get('/api/dashboard/').status_code, 401)
        User.objects.create_user('ahmed', password=PW)
        tokens = self.client.post('/api/auth/login/', {'username': 'ahmed', 'password': PW}).data
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {tokens['access']}")
        res = self.client.get('/api/dashboard/')
        self.assertEqual(res.data['message'], 'Welcome ahmed!')

    def test_logout_blacklists_refresh(self):
        User.objects.create_user('ahmed', password=PW)
        tokens = self.client.post('/api/auth/login/', {'username': 'ahmed', 'password': PW}).data
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {tokens['access']}")
        self.assertEqual(self.client.post('/api/auth/logout/', {'refresh': tokens['refresh']}).status_code, 205)
        res = self.client.post('/api/auth/refresh/', {'refresh': tokens['refresh']})
        self.assertEqual(res.status_code, 401)


class GoogleSignInTests(APITestCase):
    def post_google(self, credential='test-credential'):
        return self.client.post(
            '/api/auth/google/',
            {'credential': credential},
        )

    def test_missing_credential_is_rejected(self):
        res = self.client.post('/api/auth/google/', {})
        self.assertEqual(res.status_code, 400)
        self.assertIn('credential', res.data)

    @patch('main_app.views.verify_google_credential')
    def test_invalid_google_credential_is_rejected(self, verify_google):
        verify_google.side_effect = ValueError('invalid token')
        res = self.post_google()
        self.assertEqual(res.status_code, 401)

    @patch('main_app.views.verify_google_credential')
    def test_new_google_account_is_created_and_returns_tokens(self, verify_google):
        verify_google.return_value = {
            'sub': 'google-sub-1',
            'email': 'new.user@example.com',
            'name': 'New Google User',
            'email_verified': True,
        }

        res = self.post_google()

        self.assertEqual(res.status_code, 200)
        self.assertIn('access', res.data)
        self.assertIn('refresh', res.data)

        user = User.objects.get(username='New Google User')
        self.assertEqual(user.email, 'new.user@example.com')
        self.assertEqual(user.google_sub, 'google-sub-1')
        self.assertFalse(user.has_usable_password())

    @patch('main_app.views.verify_google_credential')
    def test_duplicate_google_name_gets_suffix(self, verify_google):
        existing = User.objects.create_user(
            username='Alex Smith',
            email='first.alex@example.com',
            google_sub='first-alex',
        )
        verify_google.return_value = {
            'sub': 'second-alex',
            'email': 'second.alex@example.com',
            'name': 'Alex Smith',
            'email_verified': True,
        }

        res = self.post_google()

        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.data['user']['username'], 'Alex Smith1')
        self.assertEqual(User.objects.get(google_sub='second-alex').username, 'Alex Smith1')
        existing.refresh_from_db()
        self.assertEqual(existing.username, 'Alex Smith')

    @patch('main_app.views.verify_google_credential')
    def test_existing_google_sub_logs_in(self, verify_google):
        user = User.objects.create_user(
            'existing-user',
            email='existing@example.com',
            password=PW,
            google_sub='google-sub-2',
        )
        verify_google.return_value = {
            'sub': 'google-sub-2',
            'email': 'existing@example.com',
            'email_verified': True,
        }

        res = self.post_google()

        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.data['user']['id'], user.id)
        self.assertTrue(user.has_usable_password())

    @patch('main_app.views.verify_google_credential')
    def test_existing_email_username_is_upgraded_to_google_name(self, verify_google):
        user = User.objects.create_user(
            'old.email.name',
            email='old.email.name@example.com',
            password=None,
            google_sub='google-sub-old-name',
        )
        verify_google.return_value = {
            'sub': 'google-sub-old-name',
            'email': 'old.email.name@example.com',
            'name': 'Google Display Name',
            'email_verified': True,
        }

        res = self.post_google()

        self.assertEqual(res.status_code, 200)
        user.refresh_from_db()
        self.assertEqual(user.username, 'Google Display Name')

    @patch('main_app.views.verify_google_credential')
    def test_password_account_with_same_email_is_not_linked(self, verify_google):
        user = User.objects.create_user(
            'password-user',
            email='linked@example.com',
            password=PW,
        )
        verify_google.return_value = {
            'sub': 'google-sub-3',
            'email': 'LINKED@example.com',
            'email_verified': True,
        }

        res = self.post_google()

        self.assertEqual(res.status_code, 409)
        self.assertIn('username and password', res.data['detail'])
        user.refresh_from_db()
        self.assertIsNone(user.google_sub)
        self.assertEqual(User.objects.count(), 1)

    @patch('main_app.views.verify_google_credential')
    def test_unverified_email_is_rejected(self, verify_google):
        verify_google.return_value = {
            'sub': 'google-sub-4',
            'email': 'unverified@example.com',
            'email_verified': False,
        }

        res = self.post_google()

        self.assertEqual(res.status_code, 400)
        self.assertFalse(User.objects.filter(email='unverified@example.com').exists())

class RunScanTaskTests(APITransactionTestCase):
    def setUp(self):
        self.summary_task = self.enterContext(patch("main_app.tasks.generate_scan_summary.delay"))
        self.enterContext(patch("main_app.tasks.summarize_scan", return_value=""))
        media_root = self.enterContext(TemporaryDirectory())
        workspace = self.enterContext(TemporaryDirectory())
        self.enterContext(override_settings(MEDIA_ROOT=media_root, SCAN_WORKSPACE=workspace,
                                            SCAN_RUNNER="fake", DEBUG=True))
        os.makedirs(Path(media_root) / "projects")
        make_zip(Path(media_root) / "projects" / "demo.zip", {"app/main.py": b"print(1)\n"})
        ScanRule.objects.create(tool="semgrep", level="basic", enabled=True,
                                min_severity="medium", timeout_seconds=300)

        self.owner = User.objects.create_user("report-owner", password=PW)
        self.other_user = User.objects.create_user("other-user", password=PW)
        project = Project.objects.create(
            owner=self.owner,
            name="Demo",
            description="Test project",
            zip_file="projects/demo.zip",
        )
        self.scan = Scan.objects.create(project=project)

    def test_scan_goes_from_queued_to_completed_with_pdf(self):
        self.assertEqual(self.scan.status, "queued")

        run_scan.run(self.scan.pk)
        self.scan.refresh_from_db()

        self.assertEqual(self.scan.status, "completed")
        self.summary_task.assert_called_once_with(self.scan.pk)
        self.assertIsNotNone(self.scan.started_at)
        self.assertIsNotNone(self.scan.finished_at)
        report = Report.objects.get(scan=self.scan)
        with report.pdf_file.open("rb") as pdf:
            self.assertEqual(pdf.read(5), b"%PDF-")

    def test_finished_scan_is_not_run_again(self):
        run_scan.run(self.scan.pk)
        self.scan.refresh_from_db()
        started_at = self.scan.started_at
        report = Report.objects.get(scan=self.scan)

        run_scan.run(self.scan.pk)
        self.scan.refresh_from_db()

        self.assertEqual(self.scan.started_at, started_at)
        self.assertEqual(Report.objects.get(scan=self.scan).pk, report.pk)

    def test_late_worker_does_not_start_failed_scan(self):
        # fail_stuck_scans (or a queue failure) marked it failed before the worker got the task.
        Scan.objects.filter(pk=self.scan.pk).update(status="failed", error="stuck")

        run_scan.run(self.scan.pk)
        self.scan.refresh_from_db()

        self.assertEqual(self.scan.status, "failed")
        self.assertEqual(self.scan.error, "stuck")
        self.assertIsNone(self.scan.started_at)
        self.assertFalse(Report.objects.filter(scan=self.scan).exists())

    def test_summary_queue_failure_preserves_scan_and_pdf(self):
        self.summary_task.side_effect = RuntimeError("broker unavailable")
        with self.assertLogs("main_app.tasks", level="ERROR"):
            run_scan.run(self.scan.pk)
        self.scan.refresh_from_db()
        self.assertEqual(self.scan.status, "completed")
        self.assertTrue(Report.objects.filter(scan=self.scan).exists())

    def test_only_owner_can_download_automatically_generated_report(self):
        run_scan.run(self.scan.pk)
        url = f"/api/scans/{self.scan.pk}/report/download/"

        self.client.force_authenticate(user=self.other_user)
        self.assertEqual(self.client.get(url).status_code, 404)

        self.client.force_authenticate(user=self.owner)
        response = self.client.get(url)
        try:
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response["Content-Type"], "application/pdf")
            pdf = b"".join(response.streaming_content)
            self.assertTrue(pdf.startswith(b"%PDF-"))
        finally:
            response.close()

    @patch("main_app.reports.build_report_pdf")
    def test_failed_pdf_generation_preserves_completed_scan(self, build_report_pdf):
        build_report_pdf.side_effect = RuntimeError("PDF generation failed")

        with self.assertLogs("main_app.tasks", level="ERROR") as logs:
            run_scan.run(self.scan.pk)
        self.assertIn(f"PDF generation failed for scan {self.scan.pk}", logs.output[0])
        self.scan.refresh_from_db()

        self.assertEqual(self.scan.status, "completed")
        self.assertEqual(self.scan.error, "")
        self.assertIsNotNone(self.scan.finished_at)
        self.assertFalse(Report.objects.filter(scan=self.scan).exists())


class FailStuckScansTests(TestCase):
    """fail_stuck_scans marks scans failed after STUCK_SCAN_HOURS in queued or running."""

    def setUp(self):
        owner = User.objects.create_user('stuck-owner', password=PW)
        self.project = Project.objects.create(owner=owner, name='P', description='d', zip_file='projects/p.zip')

    def make_scan(self, status, hours_ago, started_hours_ago=None):
        scan = Scan.objects.create(project=self.project, status=status)
        now = timezone.now()
        started = now - timedelta(hours=started_hours_ago) if started_hours_ago is not None else None
        # created_at uses auto_now_add, so move it back with update().
        Scan.objects.filter(pk=scan.pk).update(created_at=now - timedelta(hours=hours_ago), started_at=started)
        return scan

    def run_command(self):
        out = io.StringIO()
        call_command('fail_stuck_scans', stdout=out)
        return out.getvalue()

    def test_old_queued_and_running_scans_are_failed(self):
        queued = self.make_scan('queued', hours_ago=3)
        running = self.make_scan('running', hours_ago=3, started_hours_ago=3)

        self.assertIn('marked 2 stuck scan(s)', self.run_command())

        for scan in (queued, running):
            scan.refresh_from_db()
            self.assertEqual(scan.status, 'failed')
            self.assertIn('did not finish within 2 hours', scan.error)
            self.assertIsNotNone(scan.finished_at)

    def test_recent_and_finished_scans_are_kept(self):
        queued = self.make_scan('queued', hours_ago=1)
        running = self.make_scan('running', hours_ago=5, started_hours_ago=1)
        completed = self.make_scan('completed', hours_ago=5)

        self.assertIn('marked 0 stuck scan(s)', self.run_command())

        self.assertEqual(Scan.objects.get(pk=queued.pk).status, 'queued')
        self.assertEqual(Scan.objects.get(pk=running.pk).status, 'running')
        self.assertEqual(Scan.objects.get(pk=completed.pk).status, 'completed')

    @override_settings(STUCK_SCAN_HOURS=0.5)
    def test_hours_come_from_settings(self):
        scan = self.make_scan('queued', hours_ago=1)

        self.run_command()

        scan.refresh_from_db()
        self.assertEqual(scan.status, 'failed')
        self.assertIn('within 0.5 hours', scan.error)


class DeleteOldZipsTests(TestCase):
    """delete_old_zips removes old project ZIPs, keeps results, and never touches active scans."""

    def setUp(self):
        self.media = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(override_settings(MEDIA_ROOT=str(self.media)))
        (self.media / 'projects').mkdir()
        self.owner = User.objects.create_user('zip-owner', password=PW)

    def make_project(self, name, days_ago, file_days_ago=None):
        path = self.media / 'projects' / name
        path.write_bytes(b'zip')
        # The command uses the file's own age, so move its modified time back too.
        file_age = (timezone.now() - timedelta(days=days_ago if file_days_ago is None else file_days_ago)).timestamp()
        os.utime(path, (file_age, file_age))
        project = Project.objects.create(owner=self.owner, name=name, description='d',
                                         zip_file=f'projects/{name}')
        # created_at uses auto_now_add, so move it back with update().
        Project.objects.filter(pk=project.pk).update(created_at=timezone.now() - timedelta(days=days_ago))
        return project

    def test_replaced_zip_on_old_project_is_kept(self):
        # Old project, but the ZIP was uploaded again from Edit project today.
        project = self.make_project('replaced.zip', days_ago=8, file_days_ago=0)

        self.assertIn('deleted 0 ZIP file(s)', self.run_command())

        self.assertTrue((self.media / 'projects' / 'replaced.zip').exists())
        project.refresh_from_db()
        self.assertEqual(project.zip_file.name, 'projects/replaced.zip')

    def run_command(self, *args):
        out = io.StringIO()
        with self.captureOnCommitCallbacks(execute=True):
            call_command('delete_old_zips', *args, stdout=out)
        return out.getvalue()

    def test_old_zip_is_deleted_and_results_kept(self):
        project = self.make_project('old.zip', days_ago=8)
        scan = Scan.objects.create(project=project, status='completed')
        (self.media / 'reports').mkdir()
        (self.media / 'reports' / 'r.pdf').write_bytes(b'%PDF-')
        Report.objects.create(scan=scan, pdf_file='reports/r.pdf')

        self.assertIn('deleted 1 ZIP file(s) older than 7 days', self.run_command())

        self.assertFalse((self.media / 'projects' / 'old.zip').exists())
        project.refresh_from_db()
        self.assertFalse(project.zip_file)
        self.assertTrue(Scan.objects.filter(pk=scan.pk).exists())
        self.assertTrue((self.media / 'reports' / 'r.pdf').exists())

    def test_dry_run_deletes_nothing(self):
        project = self.make_project('old.zip', days_ago=8)

        output = self.run_command('--dry-run')

        self.assertIn('would delete projects/old.zip', output)
        self.assertIn('would delete 1 ZIP file(s)', output)
        self.assertTrue((self.media / 'projects' / 'old.zip').exists())
        project.refresh_from_db()
        self.assertEqual(project.zip_file.name, 'projects/old.zip')

    def test_recent_zip_and_active_scan_are_kept(self):
        self.make_project('new.zip', days_ago=2)
        busy = self.make_project('busy.zip', days_ago=8)
        Scan.objects.create(project=busy, status='running')

        self.assertIn('deleted 0 ZIP file(s)', self.run_command())

        self.assertTrue((self.media / 'projects' / 'new.zip').exists())
        self.assertTrue((self.media / 'projects' / 'busy.zip').exists())

    @override_settings(ZIP_RETENTION_DAYS=1)
    def test_days_come_from_settings(self):
        self.make_project('two-days.zip', days_ago=2)

        self.assertIn('deleted 1 ZIP file(s) older than 1 days', self.run_command())
        self.assertFalse((self.media / 'projects' / 'two-days.zip').exists())

    def test_missing_file_is_not_an_error(self):
        project = self.make_project('gone.zip', days_ago=8)
        (self.media / 'projects' / 'gone.zip').unlink()

        self.assertIn('deleted 1 ZIP file(s)', self.run_command())
        project.refresh_from_db()
        self.assertFalse(project.zip_file)

    def test_path_outside_media_root_is_refused(self):
        outside = self.media.parent / f'outside-{self.media.name}.txt'
        outside.write_bytes(b'keep me')
        self.addCleanup(outside.unlink, missing_ok=True)

        self.assertFalse(delete_media_file(f'../{outside.name}'))
        self.assertFalse(delete_media_file(str(outside)))
        self.assertTrue(outside.exists())


@skipUnless(connection.vendor == 'postgresql', 'SQLite has no row locks (select_for_update)')
class ScanLimitRaceTests(APITransactionTestCase):
    """Two scan requests at the same moment: only one may start."""

    @patch('main_app.views.run_scan')
    def test_two_requests_at_the_same_moment(self, run_scan_mock):
        owner = User.objects.create_user('racer', password=PW)
        project = Project.objects.create(owner=owner, name='Race', description='d', zip_file='projects/race.zip')
        barrier = threading.Barrier(2)
        codes = []

        def send():
            client = APIClient()
            client.force_authenticate(owner)
            barrier.wait()
            try:
                codes.append(client.post('/api/scans/', {'project': project.id, 'level': 'basic'},
                                         format='json').status_code)
            finally:
                connection.close()

        threads = [threading.Thread(target=send) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(sorted(codes), [201, 429])
        self.assertEqual(Scan.objects.filter(project=project).count(), 1)


class ScanRouteTests(APITestCase):
    """Issue #11: /api/scans/ and /api/scans/<id>/."""

    def setUp(self):
        self.owner = User.objects.create_user('owner', password=PW)
        self.other = User.objects.create_user('other', password=PW)
        self.project = Project.objects.create(
            owner=self.owner, name='Mine', description='d', zip_file='projects/mine.zip',
        )
        self.other_project = Project.objects.create(
            owner=self.other, name='Theirs', description='d', zip_file='projects/theirs.zip',
        )
        # Log in as owner for every request, without going through /api/auth/login/.
        self.client.force_authenticate(self.owner)

    # --- POST /api/scans/ ---

    @patch('main_app.views.run_scan')
    def test_create_scan_queues_the_job(self, run_scan_mock):
        with self.captureOnCommitCallbacks(execute=True):
            res = self.client.post('/api/scans/', {'project': self.project.id, 'level': 'basic'}, format='json')

        self.assertEqual(res.status_code, 201)
        self.assertEqual(res.data['status'], 'queued')
        self.assertEqual(res.data['project_name'], 'Mine')
        run_scan_mock.delay.assert_called_once_with(res.data['id'])

    @patch('main_app.views.run_scan')
    def test_client_cannot_set_status_or_score(self, run_scan_mock):
        res = self.client.post(
            '/api/scans/',
            {'project': self.project.id, 'level': 'basic', 'status': 'completed', 'score': 100},
            format='json',
        )

        self.assertEqual(res.status_code, 201)
        self.assertEqual(res.data['status'], 'queued')
        self.assertIsNone(res.data['score'])

    @patch('main_app.views.run_scan')
    def test_cannot_scan_another_users_project(self, run_scan_mock):
        with self.captureOnCommitCallbacks(execute=True):
            res = self.client.post('/api/scans/', {'project': self.other_project.id, 'level': 'basic'}, format='json')

        self.assertEqual(res.status_code, 400)
        self.assertIn('project', res.data)
        self.assertFalse(Scan.objects.exists())
        run_scan_mock.delay.assert_not_called()

    # --- scan limits ---

    def post_scan(self):
        return self.client.post('/api/scans/', {'project': self.project.id, 'level': 'basic'}, format='json')

    @patch('main_app.views.run_scan')
    def test_second_active_scan_is_blocked(self, run_scan_mock):
        Scan.objects.create(project=self.project, status='queued')

        res = self.post_scan()

        self.assertEqual(res.status_code, 429)
        self.assertIn('scan in progress', res.data['detail'])
        self.assertEqual(Scan.objects.count(), 1)
        run_scan_mock.delay.assert_not_called()

    @patch('main_app.views.run_scan')
    def test_daily_limit_is_enforced(self, run_scan_mock):
        for _ in range(10):
            Scan.objects.create(project=self.project, status='completed')

        res = self.post_scan()

        self.assertEqual(res.status_code, 429)
        self.assertIn('Daily scan limit reached (10', res.data['detail'])
        self.assertEqual(Scan.objects.count(), 10)

    @patch('main_app.views.run_scan')
    def test_scans_older_than_a_day_do_not_count(self, run_scan_mock):
        for _ in range(10):
            Scan.objects.create(project=self.project, status='completed')
        # created_at uses auto_now_add, so move it back with update().
        Scan.objects.update(created_at=timezone.now() - timedelta(days=1, minutes=1))

        self.assertEqual(self.post_scan().status_code, 201)

    @patch('main_app.views.run_scan')
    def test_other_users_scans_do_not_count(self, run_scan_mock):
        Scan.objects.create(project=self.other_project, status='running')
        for _ in range(10):
            Scan.objects.create(project=self.other_project, status='completed')

        self.assertEqual(self.post_scan().status_code, 201)

    @patch('main_app.views.run_scan')
    @override_settings(MAX_ACTIVE_SCANS_PER_USER=2, MAX_SCANS_PER_USER_PER_DAY=3)
    def test_limits_come_from_settings(self, run_scan_mock):
        Scan.objects.create(project=self.project, status='queued')
        self.assertEqual(self.post_scan().status_code, 201)

        Scan.objects.filter(project=self.project).update(status='completed')
        self.assertEqual(self.post_scan().status_code, 201)
        res = self.post_scan()
        self.assertEqual(res.status_code, 429)
        self.assertIn('(3 scans in 24 hours)', res.data['detail'])

    @patch('main_app.views.run_scan')
    def test_queue_failure_marks_scan_failed(self, run_scan_mock):
        run_scan_mock.delay.side_effect = ConnectionError('redis is down')

        res = self.post_scan()

        self.assertEqual(res.status_code, 503)
        self.assertIn('scan service is unavailable', res.data['detail'])
        scan = Scan.objects.get()
        self.assertEqual(scan.status, 'failed')
        self.assertIn('could not be started', scan.error)
        self.assertIsNotNone(scan.finished_at)

        # The failed scan does not lock the user out.
        run_scan_mock.delay.side_effect = None
        self.assertEqual(self.post_scan().status_code, 201)

    @patch('main_app.views.run_scan')
    def test_scan_project_without_zip_is_refused(self, run_scan_mock):
        Project.objects.filter(pk=self.project.pk).update(zip_file='')

        res = self.post_scan()

        self.assertEqual(res.status_code, 400)
        self.assertIn('ZIP file was removed after 7 days', str(res.data['detail']))
        self.assertFalse(Scan.objects.exists())
        run_scan_mock.delay.assert_not_called()

    def test_scans_need_login(self):
        self.client.force_authenticate(None)
        self.assertEqual(self.client.get('/api/scans/').status_code, 401)

    # --- GET /api/scans/ ---

    def test_list_shows_only_my_scans(self):
        mine = Scan.objects.create(project=self.project)
        Scan.objects.create(project=self.other_project)

        res = self.client.get('/api/scans/')

        self.assertEqual(res.status_code, 200)
        self.assertEqual([s['id'] for s in res.data], [mine.id])

    def test_project_filter_cannot_reach_other_users_scans(self):
        Scan.objects.create(project=self.other_project)

        res = self.client.get(f'/api/scans/?project={self.other_project.id}')

        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.data, [])

    # --- GET / DELETE /api/scans/<id>/ ---

    def test_other_users_scan_is_404(self):
        theirs = Scan.objects.create(project=self.other_project, status='completed')

        self.assertEqual(self.client.get(f'/api/scans/{theirs.id}/').status_code, 404)
        self.assertEqual(self.client.delete(f'/api/scans/{theirs.id}/').status_code, 404)
        self.assertTrue(Scan.objects.filter(pk=theirs.id).exists())

    def test_cannot_delete_running_scan(self):
        scan = Scan.objects.create(project=self.project, status='running')

        res = self.client.delete(f'/api/scans/{scan.id}/')

        self.assertEqual(res.status_code, 409)
        self.assertTrue(Scan.objects.filter(pk=scan.id).exists())

    def test_delete_finished_scan(self):
        scan = Scan.objects.create(project=self.project, status='completed')

        res = self.client.delete(f'/api/scans/{scan.id}/')

        self.assertEqual(res.status_code, 204)
        self.assertFalse(Scan.objects.filter(pk=scan.id).exists())


def make_finding(scan, **kw):
    data = dict(scan=scan, tool='semgrep', title='t', severity='high')
    data.update(kw)
    return Finding.objects.create(**data)


class FindingRouteTests(APITestCase):
    """Issue #12: /api/scans/<id>/findings/ and /api/findings/<id>/."""

    def setUp(self):
        self.owner = User.objects.create_user('owner', password=PW)
        self.other = User.objects.create_user('other', password=PW)
        p = Project.objects.create(owner=self.owner, name='Mine', description='d', zip_file='p/a.zip')
        op = Project.objects.create(owner=self.other, name='Theirs', description='d', zip_file='p/b.zip')
        self.scan = Scan.objects.create(project=p, status='completed')
        self.scan2 = Scan.objects.create(project=p, status='completed')
        self.other_scan = Scan.objects.create(project=op, status='completed')
        self.f_high = make_finding(self.scan, severity='high', title='H')
        self.f_crit = make_finding(self.scan, severity='critical', title='C', status='fixed')
        self.f_low = make_finding(self.scan, severity='low', title='L')
        make_finding(self.scan2, severity='high', title='Other scan')
        self.f_theirs = make_finding(self.other_scan, severity='high', title='Theirs')
        self.client.force_authenticate(self.owner)

    def ids(self, res):
        return [f['id'] for f in res.data]

    def test_list_only_this_scan_ordered(self):
        res = self.client.get(f'/api/scans/{self.scan.id}/findings/')
        self.assertEqual(res.status_code, 200)
        self.assertEqual(self.ids(res), [self.f_high.id, self.f_crit.id, self.f_low.id])

    def test_filters(self):
        base = f'/api/scans/{self.scan.id}/findings/'
        self.assertEqual(self.ids(self.client.get(base + '?severity=critical')), [self.f_crit.id])
        self.assertEqual(self.ids(self.client.get(base + '?status=fixed')), [self.f_crit.id])
        self.assertEqual(self.ids(self.client.get(base + '?severity=critical&status=open')), [])
        self.assertEqual(self.ids(self.client.get(base + '?severity=bogus')), [])

    def test_list_other_users_scan_is_404(self):
        self.assertEqual(self.client.get(f'/api/scans/{self.other_scan.id}/findings/').status_code, 404)

    def test_login_required(self):
        self.client.force_authenticate(None)
        self.assertEqual(self.client.get(f'/api/scans/{self.scan.id}/findings/').status_code, 401)
        self.assertEqual(self.client.get(f'/api/findings/{self.f_high.id}/').status_code, 401)

    def test_retrieve_own_and_theirs(self):
        self.assertEqual(self.client.get(f'/api/findings/{self.f_high.id}/').status_code, 200)
        self.assertEqual(self.client.get(f'/api/findings/{self.f_theirs.id}/').status_code, 404)

    def test_put_updates_status_only(self):
        res = self.client.put(
            f'/api/findings/{self.f_high.id}/',
            {'status': 'false_positive', 'title': 'HACKED', 'severity': 'info'},
            format='json')
        self.assertEqual(res.status_code, 200)
        self.f_high.refresh_from_db()
        self.assertEqual((self.f_high.status, self.f_high.title, self.f_high.severity),
                         ('false_positive', 'H', 'high'))

    def test_put_rejects_bad_or_missing_status(self):
        for body in ({'status': 'done'}, {'status': ''}, {}):
            res = self.client.put(f'/api/findings/{self.f_high.id}/', body, format='json')
            self.assertEqual(res.status_code, 400, body)

    def test_put_on_other_users_finding_is_404_and_unchanged(self):
        res = self.client.put(f'/api/findings/{self.f_theirs.id}/', {'status': 'fixed'}, format='json')
        self.assertEqual(res.status_code, 404)
        self.f_theirs.refresh_from_db()
        self.assertEqual(self.f_theirs.status, 'open')

    def test_other_methods_are_405(self):
        url = f'/api/findings/{self.f_high.id}/'
        self.assertEqual(self.client.patch(url, {'status': 'fixed'}, format='json').status_code, 405)
        self.assertEqual(self.client.delete(url).status_code, 405)
        self.assertEqual(self.client.post(f'/api/scans/{self.scan.id}/findings/', {}, format='json').status_code, 405)


def make_zip(path, entries):
    """Write a ZIP to `path`. entries: {name: bytes} or {name: ZipInfo-with-bytes tuple}."""
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            if isinstance(data, tuple):
                zf.writestr(data[0], data[1])
            else:
                zf.writestr(name, data)


BIG_ZIP_ENTRIES = 70_000


class ExtractProjectZipTests(SimpleTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        buffer = io.BytesIO()  # built once: more than 65,535 entries makes Python write zip64 records
        make_zip(buffer, {f'f{i}.py': b'x' for i in range(BIG_ZIP_ENTRIES)})
        cls.big_zip = buffer.getvalue()

    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.zip = self.base / 'upload.zip'
        settings_override = override_settings(SCAN_WORKSPACE=str(self.base / 'ws'))
        settings_override.enable()
        self.addCleanup(settings_override.disable)

    def assertRejected(self, code, scan_id=1):
        with self.assertRaises(UnsafeArchiveError) as ctx:
            extract_project_zip(self.zip, scan_id)
        self.assertEqual(ctx.exception.code, code)
        message = str(ctx.exception)
        self.assertIn(code, message)
        self.assertIn('Nothing was extracted or scanned.', message)
        self.assertFalse(workspace_path(scan_id).exists())  # nothing left behind
        return message

    def extract(self, entries, scan_id=1):
        make_zip(self.zip, entries)
        return extract_project_zip(self.zip, scan_id)

    def files_in(self, result):
        return sorted(p.relative_to(result.code_dir).as_posix() for p in result.code_dir.rglob('*') if p.is_file())

    def ignored(self, result):
        return {(row['rule'], row['folder']) for row in result.coverage['ignored']}

    def symlink(self, name):
        info = zipfile.ZipInfo(name)
        info.external_attr = 0o120777 << 16
        return info

    def test_extracts_files_into_code_dir(self):
        result = self.extract({'app.py': b'print(1)', 'src/util.py': b'x = 1'}, 7)
        self.assertEqual(result.code_dir, workspace_path(7) / 'code')
        self.assertEqual((result.code_dir / 'src' / 'util.py').read_bytes(), b'x = 1')
        self.assertEqual((result.files, result.bytes, result.skipped), (2, 13, 0))
        self.assertEqual(result.coverage['ignored'], [])

    def test_path_traversal_is_rejected_and_nothing_is_written_outside(self):
        make_zip(self.zip, {'ok.py': b'1', 'x': ('../../evil.txt', b'pwned')})
        self.assertRejected('SD-ZIP-PATH')
        self.assertFalse((self.base / 'evil.txt').exists())
        self.assertFalse((self.base / 'ws' / 'evil.txt').exists())

    def test_absolute_drive_and_backslash_paths_are_rejected(self):
        for bad in ('/etc/cron.d/x', 'C:/Windows/x.txt', '..\\evil.txt'):
            make_zip(self.zip, {'x': (bad, b'1')})
            self.assertRejected('SD-ZIP-PATH')

    def test_traversal_inside_an_ignored_folder_is_still_rejected(self):
        make_zip(self.zip, {'x': ('node_modules/../../evil', b'1'), 'a.py': b'1'})
        self.assertRejected('SD-ZIP-PATH')

    def test_symlink_in_kept_code_is_rejected_with_a_helpful_message(self):
        make_zip(self.zip, {
            'a': (self.symlink('docs/CLAUDE.md'), '/etc/passwd'),
            'b': (self.symlink('docs/b.md'), '/etc/passwd'),
            'c': (self.symlink('docs/c.md'), '/etc/passwd'),
            'app.py': b'1',
        })
        message = self.assertRejected('SD-ZIP-SYMLINK')
        self.assertIn('3 symbolic links', message)
        self.assertIn("'docs/CLAUDE.md'", message)
        self.assertIn('Fix:', message)

    def test_symlinks_in_node_modules_do_not_reject_the_zip(self):
        result = self.extract({
            'app.js': b'1',
            'node_modules/.bin/tool': (self.symlink('node_modules/.bin/tool'), '../tool/cli.js'),
        })
        self.assertEqual(self.files_in(result), ['app.js'])

    def test_encrypted_entry_is_rejected(self):
        make_zip(self.zip, {'secret.txt': b'1'})
        data = bytearray(self.zip.read_bytes())
        central = data.index(b'PK\x01\x02')
        data[central + 8] |= 0x1  # "encrypted" bit in the general purpose flags
        self.zip.write_bytes(bytes(data))
        self.assertRejected('SD-ZIP-ENCRYPTED')

    @override_settings(SCAN_MAX_FILES=2)
    def test_too_many_files(self):
        make_zip(self.zip, {f'f{i}.py': b'1' for i in range(3)})
        self.assertRejected('SD-ZIP-FILES')

    @override_settings(SCAN_MAX_ENTRIES=2)
    def test_too_many_entries_is_rejected_before_the_zip_is_parsed(self):
        make_zip(self.zip, {f'f{i}.py': b'1' for i in range(3)})
        with patch('main_app.workspace.zipfile.ZipFile', side_effect=AssertionError('parsed')):
            self.assertRejected('SD-ZIP-ENTRIES')

    def test_zip64_zip_over_the_entry_limit_is_rejected_by_the_early_check(self):
        self.zip.write_bytes(self.big_zip)
        with override_settings(SCAN_MAX_ENTRIES=66_000), \
                patch('main_app.workspace.zipfile.ZipFile', side_effect=AssertionError('parsed')):
            self.assertRejected('SD-ZIP-ENTRIES')

    @override_settings(SCAN_MAX_FILES=100_000)
    def test_zip64_zip_under_the_entry_limit_is_accepted(self):
        # Writing 70,000 real files takes about a minute on Windows, so only the copy step is skipped.
        self.zip.write_bytes(self.big_zip)
        with patch('main_app.workspace._extract', return_value=0):
            self.assertEqual(extract_project_zip(self.zip, 1).files, BIG_ZIP_ENTRIES)

    def test_ignored_folders_are_capped_to_one_summary_row(self):
        entries = {f'd{i}/node_modules/x.js': b'12' for i in range(150)}
        entries['app.py'] = b'1'
        result = self.extract(entries)
        rows = result.coverage['ignored']
        self.assertEqual(len(rows), 101)
        self.assertEqual(rows[-1], {'rule': 'other', 'folder': '50 more folders', 'files': 50, 'bytes': 100})
        self.assertEqual(result.skipped, 150)
        self.assertEqual(self.files_in(result), ['app.py'])
        self.assertEqual(json.loads(json.dumps(result.coverage)), result.coverage)

    @override_settings(SCAN_MAX_UPLOAD_BYTES=10)
    def test_upload_size_is_checked_first(self):
        make_zip(self.zip, {'a.py': b'1' * 100})
        self.assertRejected('SD-ZIP-UPLOAD-SIZE')

    @override_settings(SCAN_MAX_FILE_BYTES=10)
    def test_oversized_file_is_skipped_and_recorded_not_rejected(self):
        result = self.extract({'big.txt': b'a' * 11, 'ok.py': b'1'})
        self.assertEqual(self.files_in(result), ['ok.py'])
        self.assertEqual(result.coverage['too_large'], [{'name': 'big.txt', 'bytes': 11}])

    @override_settings(SCAN_MAX_FILE_BYTES=10)
    def test_zip_with_only_oversized_files_has_nothing_to_scan(self):
        make_zip(self.zip, {'big.txt': b'a' * 11})
        self.assertRejected('SD-ZIP-EMPTY')

    @override_settings(SCAN_MAX_TOTAL_BYTES=15)
    def test_total_size_too_large(self):
        make_zip(self.zip, {'a.txt': b'a' * 10, 'b.txt': b'b' * 10})
        self.assertRejected('SD-ZIP-SIZE')

    @override_settings(SCAN_MAX_TOTAL_BYTES=15)
    def test_ignored_files_never_count_towards_the_total(self):
        result = self.extract({'a.py': b'1', 'node_modules/big.js': b'x' * 100})
        self.assertEqual(self.files_in(result), ['a.py'])

    @override_settings(SCAN_RATIO_FLOOR_BYTES=1000)
    def test_extreme_compression_ratio_is_rejected(self):
        make_zip(self.zip, {'zeros.bin': b'\0' * 2_000_000})
        self.assertRejected('SD-ZIP-RATIO')

    @override_settings(SCAN_RATIO_FLOOR_BYTES=1000)
    def test_small_highly_compressible_file_below_floor_is_fine(self):
        self.assertEqual(self.extract({'a.txt': b'a' * 500, 'b.py': b'ok'}).files, 2)

    def test_header_that_lies_about_size_is_rejected(self):
        make_zip(self.zip, {'a.txt': b'a' * 5000})
        data = bytearray(self.zip.read_bytes())
        central = data.index(b'PK\x01\x02')
        data[central + 24:central + 28] = (10).to_bytes(4, 'little')  # declared size
        self.zip.write_bytes(bytes(data))
        self.assertRejected('SD-ZIP-CORRUPT')

    def test_bytes_written_are_counted_not_just_declared(self):
        # Pretend the planning step was fooled by a lying header: the copy loop
        # must still stop once more than the limit has really been written.
        make_zip(self.zip, {'a.txt': b'a' * 100})
        with zipfile.ZipFile(self.zip) as zf:
            info = zf.infolist()[0]
        with override_settings(SCAN_MAX_FILE_BYTES=50), \
                patch('main_app.workspace._plan', return_value=([(info, ('a.txt',))], {})):
            self.assertRejected('SD-ZIP-SIZE')

    def test_duplicate_names_are_rejected_ignoring_case(self):
        make_zip(self.zip, {'src/App.py': b'1', 'src/app.py': b'2'})
        message = self.assertRejected('SD-ZIP-DUPLICATE')
        self.assertIn("'src/app.py'", message)

    def test_always_ignored_folders_are_skipped_and_recorded(self):
        result = self.extract({
            'src/app.js': b'1', 'package-lock.json': b'{}', 'requirements.txt': b'x==1',
            'node_modules/lib/index.js': b'2', 'a/node_modules/x.js': b'3', '__pycache__/m.pyc': b'4',
            'lib/site-packages/p.py': b'5', '.tox/t.py': b'6', '.venv/bin/python': b'7',
            'pkg/.gradle/c.bin': b'8', '__MACOSX/._app.js': b'9', 'src/.DS_Store': b'0',
        })
        self.assertEqual(self.files_in(result), ['package-lock.json', 'requirements.txt', 'src/app.js'])
        self.assertEqual(result.skipped, 9)
        self.assertEqual(self.ignored(result), {
            ('node_modules', 'node_modules'), ('node_modules', 'a/node_modules'), ('__pycache__', '__pycache__'),
            ('site-packages', 'lib/site-packages'), ('.tox', '.tox'), ('.venv', '.venv'),
            ('.gradle', 'pkg/.gradle'), ('__macosx', '__MACOSX'), ('.DS_Store', 'src/.DS_Store'),
        })

    def test_folder_names_are_matched_ignoring_case(self):
        result = self.extract({'a.py': b'1', 'Node_Modules/x.js': b'2'})
        self.assertEqual(self.files_in(result), ['a.py'])

    def test_folders_that_used_to_be_ignored_are_now_kept(self):
        entries = {
            'dist/bundle.js': b'1', 'packages/a/b.js': b'2', 'static/lib.min.js': b'3', '.env': b'K=1',
            '.env.local': b'K=2', '.idea/w.xml': b'4', '.vscode/s.json': b'5', 'venv/bin/python': b'6',
        }
        self.assertEqual(self.files_in(self.extract(entries)), sorted(entries))

    def test_marker_folders_are_ignored_only_when_the_marker_is_present(self):
        cases = [
            ('target', 'pom.xml'), ('target', 'Cargo.toml'), ('target', 'build.sbt'),
            ('build', 'build.gradle'), ('build', 'build.gradle.kts'),
            ('build', 'settings.gradle'), ('build', 'settings.gradle.kts'),
            ('bin', 'App.csproj'), ('obj', 'App.fsproj'), ('obj', 'App.vbproj'), ('bin', '.classpath'),
        ]
        for folder, marker in cases:
            with self.subTest(folder=folder, marker=marker):
                without = self.extract({'src/a.py': b'1', f'{folder}/out.bin': b'2'})
                self.assertEqual(self.files_in(without), sorted(['src/a.py', f'{folder}/out.bin']))
                with_marker = self.extract({'src/a.py': b'1', f'{folder}/out.bin': b'2', marker: b'x'})
                self.assertEqual(self.files_in(with_marker), sorted(['src/a.py', marker]))
                self.assertEqual(self.ignored(with_marker), {(folder, folder)})

    def test_classpath_only_counts_for_bin(self):
        result = self.extract({'.classpath': b'x', 'obj/out.bin': b'2'})
        self.assertEqual(self.files_in(result), ['.classpath', 'obj/out.bin'])

    def test_marker_must_be_in_the_parent_folder_and_nested_folders_work(self):
        result = self.extract({
            'app/pom.xml': b'x', 'app/target/a.class': b'1', 'target/b.class': b'2', 'other/target/c.class': b'3',
        })
        self.assertEqual(self.files_in(result), ['app/pom.xml', 'other/target/c.class', 'target/b.class'])
        self.assertEqual(self.ignored(result), {('target', 'app/target')})

    def test_vendor_rules_for_go_php_and_ruby(self):
        go = {'go.mod': b'x', 'main.go': b'1', 'vendor/modules.txt': b'x', 'vendor/dep/d.go': b'2'}
        self.assertEqual(self.files_in(self.extract(go)), ['go.mod', 'main.go'])
        no_modules = {'go.mod': b'x', 'vendor/dep/d.go': b'2'}
        self.assertEqual(self.files_in(self.extract(no_modules)), ['go.mod', 'vendor/dep/d.go'])
        php = {'composer.json': b'{}', 'index.php': b'1', 'vendor/autoload.php': b'2', 'vendor/x/y.php': b'3'}
        self.assertEqual(self.files_in(self.extract(php)), ['composer.json', 'index.php'])
        no_autoload = {'composer.json': b'{}', 'vendor/x/y.php': b'3'}
        self.assertEqual(self.files_in(self.extract(no_autoload)), ['composer.json', 'vendor/x/y.php'])
        ruby = {'Gemfile': b'x', 'vendor/bundle/g.rb': b'1', 'vendor/mine/m.rb': b'2'}
        result = self.extract(ruby)
        self.assertEqual(self.files_in(result), ['Gemfile', 'vendor/mine/m.rb'])
        self.assertEqual(self.ignored(result), {('vendor/bundle', 'vendor/bundle')})
        no_gemfile = {'vendor/bundle/g.rb': b'1'}
        self.assertEqual(self.files_in(self.extract(no_gemfile)), ['vendor/bundle/g.rb'])

    def test_any_folder_with_pyvenv_cfg_is_ignored(self):
        result = self.extract({'app.py': b'1', 'myenv/pyvenv.cfg': b'home=/x', 'myenv/lib/x.py': b'2'})
        self.assertEqual(self.files_in(result), ['app.py'])
        self.assertEqual(self.ignored(result), {('pyvenv.cfg', 'myenv')})

    def test_git_folder_is_skipped_and_recorded(self):
        result = self.extract({'a.py': b'1', '.git/config': b'x', '.git/HEAD': b'ref'})
        self.assertEqual(self.files_in(result), ['a.py'])
        self.assertTrue(result.coverage['git_history_skipped'])
        self.assertTrue(result.coverage['git_folder_in_zip'])

    def test_zip_without_git_folder_is_recorded_as_such(self):
        result = self.extract({'a.py': b'1'})
        self.assertTrue(result.coverage['git_history_skipped'])
        self.assertFalse(result.coverage['git_folder_in_zip'])

    def test_coverage_record_is_plain_json_with_counts(self):
        with override_settings(SCAN_MAX_FILE_BYTES=10):
            result = self.extract({'a.py': b'1', 'node_modules/a.js': b'12', 'node_modules/b.js': b'12',
                                   'big.bin': b'z' * 11})
        self.assertEqual(result.coverage['ignored'],
                         [{'rule': 'node_modules', 'folder': 'node_modules', 'files': 2, 'bytes': 4}])
        self.assertEqual(result.coverage['too_large'], [{'name': 'big.bin', 'bytes': 11}])
        self.assertEqual(json.loads(json.dumps(result.coverage)), result.coverage)

    def test_messages_never_show_control_or_bidi_characters(self):
        evil = ['evil\u202egpj.exe', '\x07bell.py', 'zero\u200bwidth.py']
        make_zip(self.zip, {name: (self.symlink(name), 'x') for name in evil})
        with self.assertLogs('main_app.workspace', 'WARNING') as logs:
            message = self.assertRejected('SD-ZIP-SYMLINK')
        for raw in ('\u202e', '\x07', '\u200b'):
            self.assertNotIn(raw, message)
        self.assertIn("'evil?gpj.exe'", message)
        self.assertIn('\\u202e', logs.output[0])  # the log keeps the name, escaped by repr()

    def test_long_names_are_shortened_but_keep_the_extension(self):
        name = 'a' * 200 + '.py'
        make_zip(self.zip, {'x': (self.symlink(name), 'y')})
        message = self.assertRejected('SD-ZIP-SYMLINK')
        self.assertNotIn('a' * 100, message)
        self.assertIn("....py'", message)

    def test_nested_archive_is_just_a_file_and_never_opened(self):
        inner = io.BytesIO()
        make_zip(inner, {'deep.txt': b'secret'})
        result = self.extract({'readme.md': b'hi', 'vendor_pack.zip': inner.getvalue()})
        self.assertTrue((result.code_dir / 'vendor_pack.zip').is_file())
        self.assertFalse((result.code_dir / 'deep.txt').exists())

    def test_zip_with_only_archives_is_rejected(self):
        make_zip(self.zip, {'inner.zip': b'PK\x03\x04junk'})
        self.assertRejected('SD-ZIP-ARCHIVES')

    def test_empty_or_all_ignored_zip_is_rejected(self):
        make_zip(self.zip, {'node_modules/a.js': b'1'})
        self.assertRejected('SD-ZIP-EMPTY')

    def test_rar_and_non_zip_uploads_fail_with_clear_messages(self):
        self.zip.write_bytes(b'Rar!\x1a\x07\x00' + b'0' * 20)
        self.assertIn('Only ZIP files are supported for now', self.assertRejected('SD-ZIP-UNSUPPORTED'))
        self.zip.write_bytes(b'just text, named .zip')
        self.assertIn('not a valid ZIP', self.assertRejected('SD-ZIP-INVALID'))

    def test_retry_replaces_leftover_workspace(self):
        stale = workspace_path(3) / 'code'
        stale.mkdir(parents=True)
        (stale / 'old.txt').write_text('old')
        result = self.extract({'new.py': b'1'}, 3)
        self.assertFalse((result.code_dir / 'old.txt').exists())
        self.assertTrue((result.code_dir / 'new.py').exists())

    def test_cleanup_removes_workspace_and_tolerates_missing(self):
        self.extract({'a.py': b'1'}, 4)
        cleanup_workspace(4)
        self.assertFalse(workspace_path(4).exists())
        cleanup_workspace(4)  # second call must not fail


class FakeLeftover:
    def __init__(self):
        self.removed = False

    def remove(self, force=False):
        self.removed = True


class FakeContainer:
    def __init__(self, owner, kwargs):
        self.owner = owner
        self.out = next(Path(src) for src, v in kwargs['volumes'].items() if v['bind'] == '/out')
        self.status = 'created'
        self.killed = self.removed = False

    @property
    def attrs(self):
        code = 137 if self.killed else self.owner.exit_code
        return {'State': {'ExitCode': code, 'OOMKilled': self.owner.oom}}

    def start(self):
        self.status = 'running'
        if self.owner.link_to:
            os.symlink(self.owner.link_to, self.out / self.owner.output_name)
        elif self.owner.output is not None:
            (self.out / self.owner.output_name).write_text(self.owner.output)

    def wait(self, timeout=None):
        self.owner.wait_timeout = timeout
        if self.owner.wait_error:
            raise self.owner.wait_error
        if self.owner.hang and not self.killed:
            raise requests.exceptions.ReadTimeout()
        self.status = 'exited'

    def reload(self):
        pass

    def logs(self, tail=20, stdout=True, stderr=True):
        return b'boom\nline2'

    def kill(self):
        self.killed = True
        self.status = 'exited'

    def remove(self, force=False):
        self.removed = True


class FakeDocker:
    """Stands in for docker.from_env(): records what the runner asks for."""

    def __init__(self, exit_code=0, oom=False, output='{"results": []}', hang=False,
                 create_error=None, link_to=None, wait_error=None, leftovers=(), output_name='semgrep.json'):
        self.exit_code, self.oom, self.output, self.output_name = exit_code, oom, output, output_name
        self.hang, self.create_error, self.link_to = hang, create_error, link_to
        self.wait_error, self.leftovers = wait_error, list(leftovers)
        self.created = self.container = self.wait_timeout = self.list_filters = None
        self.containers = self  # so fake.containers.create(...) works

    def create(self, **kwargs):
        if self.create_error:
            raise self.create_error
        self.created = kwargs
        self.container = FakeContainer(self, kwargs)
        return self.container

    def list(self, all=False, filters=None):
        self.list_filters = filters
        return list(self.leftovers)


class ToolRunnerTests(SimpleTestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.workspace = self.base / 'ws'
        self.workdir = self.workspace / '5'
        (self.workdir / 'code').mkdir(parents=True)
        (self.workdir / 'code' / 'app.py').write_text('x = 1')
        self.rules = self.base / 'p-default.yml'
        self.rules.write_text('rules: []')
        user = f'{os.getuid()}:{os.getgid()}' if hasattr(os, 'getuid') else '1000:1000'
        override = override_settings(SCAN_WORKSPACE=str(self.workspace),
                                     SEMGREP_RULES_PATH=str(self.rules), TOOL_RUN_USER=user)
        override.enable()
        self.addCleanup(override.disable)
        self.rule = SimpleNamespace(tool='semgrep', timeout_seconds=60)

    def run_with(self, workdir=None, **options):
        fake = FakeDocker(**options)
        with patch('main_app.tool_runner.docker.from_env', return_value=fake):
            result = run_tool_container(self.rule, workdir or self.workdir)
        return result, fake

    def assertFailed(self, result, code):
        self.assertFalse(result.ok)
        self.assertEqual(result.error_code, code)
        self.assertIn(code, result.error_message)
        self.assertNotIn(str(self.base), result.error_message)  # no server paths in messages

    def can_symlink(self):
        try:
            os.symlink(self.rules, self.base / 'probe')
        except OSError:
            self.skipTest('this system cannot create symlinks')

    def test_container_is_created_with_exactly_the_locked_down_options(self):
        result, fake = self.run_with()
        kw = fake.created
        self.assertIn('@sha256:', kw['image'])
        self.assertEqual(kw['image'], settings.SEMGREP_IMAGE)
        self.assertEqual(kw['network_mode'], 'none')
        self.assertTrue(kw['read_only'])
        self.assertEqual(kw['tmpfs'], {'/tmp': ''})
        self.assertEqual(kw['environment'], {'HOME': '/tmp'})
        self.assertEqual(kw['cap_drop'], ['ALL'])
        self.assertEqual(kw['security_opt'], ['no-new-privileges'])
        self.assertEqual(kw['user'], settings.TOOL_RUN_USER)
        self.assertEqual(kw['mem_limit'], settings.TOOL_MEMORY_LIMIT)
        self.assertEqual(kw['memswap_limit'], kw['mem_limit'])
        self.assertEqual(kw['pids_limit'], settings.TOOL_PIDS_LIMIT)
        self.assertEqual(kw['nano_cpus'], int(settings.TOOL_CPUS * 1_000_000_000))
        self.assertIn('--disable-version-check', kw['command'])
        self.assertIn('--metrics=off', kw['command'])
        self.assertEqual(kw['labels'], {'securedeploy': 'tool-run', 'securedeploy.scan': '5'})
        self.assertEqual({v['bind']: v['mode'] for v in kw['volumes'].values()},
                         {'/src/target': 'ro', '/rules/p-default.yml': 'ro', '/out': 'rw'})
        self.assertEqual(set(kw['volumes']), {str((self.workdir / 'code').resolve()),
                                              str(self.rules.resolve()),
                                              str((self.workdir / 'out').resolve())})

    def test_success_returns_ok_and_the_output_path(self):
        result, fake = self.run_with(output='{"results": [{"check_id": "x"}]}')
        self.assertTrue(result.ok)
        self.assertEqual(result.output_path, (self.workdir / 'out').resolve() / 'semgrep.json')
        self.assertEqual(read_json_output(result.output_path)['results'][0]['check_id'], 'x')
        self.assertTrue(fake.container.removed)

    def test_oom_killed_fails_even_though_a_valid_empty_json_exists(self):
        result, fake = self.run_with(oom=True, exit_code=137)
        self.assertFailed(result, 'SD-TOOL-OOM')
        self.assertTrue(result.oom_killed)
        self.assertTrue((self.workdir / 'out' / 'semgrep.json').exists())  # it was there; we ignored it
        self.assertTrue(fake.container.removed)

    def test_exit_137_and_other_non_zero_exit_codes_fail(self):
        for code, expected in ((137, 'SD-TOOL-KILLED'), (2, 'SD-TOOL-EXIT'), (1, 'SD-TOOL-EXIT')):
            with self.subTest(exit_code=code):
                result, fake = self.run_with(exit_code=code)
                self.assertFailed(result, expected)
                self.assertEqual(result.exit_code, code)
                self.assertTrue(fake.container.removed)

    def test_an_exit_code_listed_as_ok_is_a_success_and_others_still_fail(self):
        spec = dataclasses.replace(tool_runner.TOOLS['semgrep'], ok_exit_codes=(0, 1))
        with patch.dict(tool_runner.TOOLS, {'semgrep': spec}):
            result, _ = self.run_with(exit_code=1)
            self.assertTrue(result.ok)
            self.assertEqual(result.exit_code, 1)
            result, _ = self.run_with(exit_code=2)
            self.assertFailed(result, 'SD-TOOL-EXIT')

    def test_every_tool_gets_the_same_sandbox_options(self):
        _, semgrep = self.run_with()
        other = dataclasses.replace(tool_runner.TOOLS['semgrep'], command=('other',), mounts=())
        self.rule = SimpleNamespace(tool='other', timeout_seconds=60)
        with patch.dict(tool_runner.TOOLS, {'other': other}):
            result, fake = self.run_with()
        self.assertTrue(result.ok)
        self.assertEqual(fake.created['command'], ['other'])
        self.assertEqual({v['bind'] for v in fake.created['volumes'].values()}, {'/src/target', '/out'})
        same = [k for k in semgrep.created if k not in ('command', 'volumes')]
        self.assertEqual({k: fake.created[k] for k in same}, {k: semgrep.created[k] for k in same})

    def test_timeout_kills_and_removes_the_container(self):
        result, fake = self.run_with(hang=True)
        self.assertFailed(result, 'SD-TOOL-TIMEOUT')
        self.assertTrue(result.timed_out)
        self.assertTrue(fake.container.killed)
        self.assertTrue(fake.container.removed)

    def test_docker_error_while_waiting_returns_a_failed_result(self):
        result, fake = self.run_with(wait_error=APIError('boom'))
        self.assertFailed(result, 'SD-TOOL-DOCKER')
        self.assertTrue(fake.container.removed)

    def test_rule_timeout_above_the_celery_limit_is_clamped(self):
        self.rule = SimpleNamespace(tool='semgrep', timeout_seconds=900)
        result, fake = self.run_with()
        self.assertEqual(fake.wait_timeout, settings.CELERY_TASK_SOFT_TIME_LIMIT - 30)

    def test_default_tool_timeout_is_below_the_celery_soft_limit(self):
        self.assertLess(settings.TOOL_TIMEOUT_SECONDS, settings.CELERY_TASK_SOFT_TIME_LIMIT - 30)
        self.rule = SimpleNamespace(tool='semgrep', timeout_seconds=None)
        result, fake = self.run_with()
        self.assertEqual(fake.wait_timeout, settings.TOOL_TIMEOUT_SECONDS)

    def test_failure_logs_the_container_output_but_not_in_the_message(self):
        with self.assertLogs('main_app.tool_runner', 'WARNING') as logs:
            result, _ = self.run_with(exit_code=2)
        self.assertTrue(any('boom' in line for line in logs.output))
        self.assertNotIn('boom', result.error_message)

    def test_leftover_containers_of_the_same_scan_are_removed_first(self):
        old = FakeLeftover()
        result, fake = self.run_with(leftovers=[old])
        self.assertTrue(old.removed)
        self.assertEqual(fake.list_filters, {'label': 'securedeploy.scan=5'})
        self.assertTrue(result.ok)

    def test_stale_output_from_an_earlier_try_is_never_used(self):
        (self.workdir / 'out').mkdir()
        (self.workdir / 'out' / 'semgrep.json').write_text('{"results": []}')
        result, _ = self.run_with(output=None)  # the container writes nothing this time
        self.assertFailed(result, 'SD-TOOL-OUTPUT-MISSING')

    def test_docker_down_image_missing_and_rules_missing_fail_without_raising(self):
        with patch('main_app.tool_runner.docker.from_env', side_effect=DockerException('down')):
            self.assertFailed(run_tool_container(self.rule, self.workdir), 'SD-TOOL-DOCKER')
        result, fake = self.run_with(create_error=ImageNotFound('missing'))
        self.assertFailed(result, 'SD-TOOL-IMAGE')
        with override_settings(SEMGREP_RULES_PATH=str(self.base / 'nope.yml')):
            result, fake = self.run_with()
        self.assertFailed(result, 'SD-TOOL-CONFIG')
        self.assertIsNone(fake.created)

    def test_unsupported_tool_and_bad_run_user_are_refused(self):
        self.rule = SimpleNamespace(tool='bandit', timeout_seconds=60)
        result, fake = self.run_with()
        self.assertFailed(result, 'SD-TOOL-UNSUPPORTED')
        self.rule = SimpleNamespace(tool='semgrep', timeout_seconds=60)
        for bad in ('0:0', 'abc', '1000'):
            with self.subTest(user=bad), override_settings(TOOL_RUN_USER=bad):
                result, fake = self.run_with()
                self.assertFailed(result, 'SD-TOOL-CONFIG')
                self.assertIsNone(fake.created)

    def test_workdir_outside_the_workspace_is_refused_before_any_container(self):
        elsewhere = self.base / 'elsewhere' / '5'
        (elsewhere / 'code').mkdir(parents=True)
        for bad in (self.workspace / '..' / 'evil' / '5', elsewhere, self.workspace):
            with self.subTest(workdir=str(bad)):
                result, fake = self.run_with(workdir=bad)
                self.assertFailed(result, 'SD-TOOL-PATH')
                self.assertIsNone(fake.created)

    def test_invalid_scan_ids_are_refused(self):
        for name in ('abc', '-1', '5.0', '12/../x'):
            with self.subTest(name=name):
                (self.workspace / name).mkdir(parents=True, exist_ok=True)
                (self.workspace / name / 'code').mkdir(exist_ok=True)
                result, fake = self.run_with(workdir=self.workspace / name)
                self.assertFailed(result, 'SD-TOOL-SCANID')
                self.assertIsNone(fake.created)

    def test_symlinked_code_dir_is_refused(self):
        self.can_symlink()
        shutil.rmtree(self.workdir / 'code')
        (self.base / 'real').mkdir()
        os.symlink(self.base / 'real', self.workdir / 'code', target_is_directory=True)
        result, fake = self.run_with()
        self.assertFailed(result, 'SD-TOOL-PATH')
        self.assertIsNone(fake.created)

    def test_symlinked_output_is_rejected_and_never_read(self):
        self.can_symlink()
        secret = self.base / 'secret.json'
        secret.write_text('{"leak": 1}')
        with patch('main_app.tool_runner.json.loads') as loads:
            result, _ = self.run_with(link_to=secret)
        self.assertFailed(result, 'SD-TOOL-OUTPUT-UNSAFE')
        loads.assert_not_called()

    @override_settings(MAX_TOOL_OUTPUT_BYTES=10)
    def test_oversized_output_is_rejected(self):
        result, _ = self.run_with(output='{"results": []}')
        self.assertFailed(result, 'SD-TOOL-OUTPUT-SIZE')

    def test_invalid_or_non_object_json_is_rejected(self):
        for text in ('not json', '[]', '"text"'):
            with self.subTest(text=text):
                result, _ = self.run_with(output=text)
                self.assertFailed(result, 'SD-TOOL-OUTPUT-JSON')


class ScanToolRunnerTests(SimpleTestCase):
    """TruffleHog, Trivy and ClamAV through the same runner, with fake Docker."""

    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.workspace = self.base / 'ws'
        self.workdir = self.workspace / '5'
        (self.workdir / 'code').mkdir(parents=True)
        self.trivy_cache = self.base / 'trivy-cache'
        (self.trivy_cache / 'db').mkdir(parents=True)
        (self.trivy_cache / 'db' / 'trivy.db').write_bytes(b'db')
        self.clamav_db = self.base / 'clamav-db'
        self.clamav_db.mkdir()
        (self.clamav_db / 'main.cvd').write_bytes(b'sigs')
        user = f'{os.getuid()}:{os.getgid()}' if hasattr(os, 'getuid') else '1000:1000'
        override = override_settings(SCAN_WORKSPACE=str(self.workspace), TOOL_RUN_USER=user,
                                     TRIVY_CACHE_PATH=str(self.trivy_cache),
                                     CLAMAV_DB_PATH=str(self.clamav_db))
        override.enable()
        self.addCleanup(override.disable)

    def run_with(self, tool, **options):
        options.setdefault('output_name', tool_runner.TOOLS[tool].output_name)
        fake = FakeDocker(**options)
        with patch('main_app.tool_runner.docker.from_env', return_value=fake):
            result = run_tool_container(SimpleNamespace(tool=tool, timeout_seconds=60), self.workdir)
        return result, fake

    def assertFailed(self, result, code):
        self.assertFalse(result.ok)
        self.assertEqual(result.error_code, code)
        self.assertNotIn(str(self.base), result.error_message)

    def binds(self, kw):
        return {v['bind']: v['mode'] for v in kw['volumes'].values()}

    def test_every_tool_runs_in_the_same_sandbox(self):
        for tool in ('trufflehog', 'trivy', 'clamav'):
            with self.subTest(tool=tool):
                result, fake = self.run_with(tool, output='{}')
                kw = fake.created
                self.assertTrue(result.ok, result.error_message)
                self.assertEqual(kw['network_mode'], 'none')
                self.assertTrue(kw['read_only'])
                self.assertEqual(kw['cap_drop'], ['ALL'])
                self.assertEqual(kw['security_opt'], ['no-new-privileges'])
                self.assertEqual(kw['user'], settings.TOOL_RUN_USER)
                self.assertEqual(kw['tmpfs'], {'/tmp': ''})
                self.assertEqual(kw['memswap_limit'], kw['mem_limit'])
                self.assertEqual(kw['labels'], {'securedeploy': 'tool-run', 'securedeploy.scan': '5'})
                self.assertEqual(self.binds(kw)['/src/target'], 'ro')
                self.assertEqual(self.binds(kw)['/out'], 'rw')
                self.assertTrue(fake.container.removed)

    def test_trufflehog_writes_through_a_capped_shell_redirect(self):
        result, fake = self.run_with('trufflehog', output='{"DetectorName": "AWS"}\n')
        kw = fake.created
        self.assertEqual(kw['image'], settings.TRUFFLEHOG_IMAGE)
        self.assertEqual(kw['mem_limit'], settings.TRUFFLEHOG_MEMORY_LIMIT)
        self.assertEqual(kw['entrypoint'], ['sh', '-c'])
        self.assertEqual(len(kw['command']), 1)
        script = kw['command'][0]
        self.assertTrue(script.startswith('ulimit -f '))
        self.assertIn(' && exec ', script)   # no cap, no run
        self.assertIn('--no-verification', script)
        self.assertTrue(script.endswith('> /out/trufflehog.jsonl'))
        self.assertEqual(set(self.binds(kw)), {'/src/target', '/out'})
        self.assertTrue(result.ok)
        self.assertEqual(result.output_path.name, 'trufflehog.jsonl')

    def test_trufflehog_lines_are_left_to_the_parser_and_empty_output_is_fine(self):
        for text in ('not json\n{"a": 1}\n', ''):
            with self.subTest(text=text):
                result, _ = self.run_with('trufflehog', output=text)
                self.assertTrue(result.ok)
                self.assertEqual(read_jsonl_output(result.output_path)[0], [{'a': 1}] if text else [])

    def test_trivy_runs_offline_with_its_cache_read_only(self):
        result, fake = self.run_with('trivy', output='{"Results": []}')
        kw = fake.created
        self.assertEqual(kw['image'], settings.TRIVY_IMAGE)
        self.assertEqual(kw['mem_limit'], settings.TRIVY_MEMORY_LIMIT)
        self.assertIsNone(kw['entrypoint'])
        for flag in ('--skip-db-update', '--skip-check-update', '--offline-scan', '--cache-dir'):
            self.assertIn(flag, kw['command'])
        self.assertIn('vuln,misconfig,secret', kw['command'])
        self.assertEqual(self.binds(kw)['/trivy-cache'], 'ro')
        self.assertIn(str(self.trivy_cache.resolve()), kw['volumes'])
        self.assertTrue(result.ok)
        self.assertEqual(result.output_path.name, 'trivy.json')
        result, _ = self.run_with('trivy', output='not json')
        self.assertFailed(result, 'SD-TOOL-OUTPUT-JSON')

    def test_clamav_exit_1_is_a_finished_scan_and_2_is_an_error(self):
        for code in (0, 1):
            with self.subTest(exit_code=code):
                result, fake = self.run_with('clamav', exit_code=code, output='/src/target/a: X FOUND\n')
                self.assertTrue(result.ok)
                self.assertEqual(result.exit_code, code)
        kw = fake.created
        self.assertEqual(kw['image'], settings.CLAMAV_IMAGE)
        self.assertEqual(kw['mem_limit'], settings.CLAMAV_MEMORY_LIMIT)
        self.assertEqual(kw['entrypoint'], ['clamscan'])
        self.assertIn('--log=/out/clamav.log', kw['command'])
        self.assertEqual(self.binds(kw)['/clamav-db'], 'ro')
        result, _ = self.run_with('clamav', exit_code=2)
        self.assertFailed(result, 'SD-TOOL-EXIT')

    def test_missing_or_empty_tool_data_fails_before_any_container(self):
        for tool, setting in (('trivy', 'TRIVY_CACHE_PATH'), ('clamav', 'CLAMAV_DB_PATH')):
            empty = self.base / f'empty-{tool}'
            empty.mkdir()
            for path in (self.base / 'nope', empty):
                with self.subTest(tool=tool, path=path.name), override_settings(**{setting: str(path)}):
                    result, fake = self.run_with(tool)
                    self.assertFailed(result, 'SD-TOOL-DATA')
                    self.assertIsNone(fake.created)

    def test_missing_image_fails_and_is_never_pulled(self):
        for tool in ('trufflehog', 'trivy', 'clamav'):
            with self.subTest(tool=tool):
                result, _ = self.run_with(tool, create_error=ImageNotFound('missing'))
                self.assertFailed(result, 'SD-TOOL-IMAGE')

    def test_text_and_jsonl_output_get_the_same_file_checks(self):
        for tool in ('trufflehog', 'clamav'):
            with self.subTest(tool=tool):
                result, _ = self.run_with(tool, output=None)
                self.assertFailed(result, 'SD-TOOL-OUTPUT-MISSING')
                with override_settings(MAX_TOOL_OUTPUT_BYTES=10):
                    result, _ = self.run_with(tool, output='x' * 11)
                self.assertFailed(result, 'SD-TOOL-OUTPUT-SIZE')

    def test_symlinked_text_output_is_rejected(self):
        secret = self.base / 'secret.txt'
        secret.write_text('leak')
        try:
            os.symlink(secret, self.base / 'probe')
        except OSError:
            self.skipTest('this system cannot create symlinks')
        for tool in ('trufflehog', 'clamav'):
            with self.subTest(tool=tool):
                result, _ = self.run_with(tool, link_to=secret)
                self.assertFailed(result, 'SD-TOOL-OUTPUT-UNSAFE')


class ReadJsonlOutputTests(SimpleTestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)

    def write(self, content):
        path = self.base / 'out.jsonl'
        path.write_bytes(content if isinstance(content, bytes) else content.encode())
        return path

    def test_normal_file_returns_every_object(self):
        objects, errors = read_jsonl_output(self.write('{"a": 1}\n{"b": 2}\n'))
        self.assertEqual(objects, [{'a': 1}, {'b': 2}])
        self.assertEqual(errors, [])

    def test_empty_file_returns_nothing(self):
        self.assertEqual(read_jsonl_output(self.write('')), ([], []))

    def test_blank_lines_are_skipped_and_still_counted(self):
        objects, errors = read_jsonl_output(self.write('{"a": 1}\r\n\r\n   \n{bad\n'))
        self.assertEqual(objects, [{'a': 1}])
        self.assertEqual(errors, [{'type': 'InvalidLine', 'line': 4}])

    def test_one_bad_line_among_good_ones(self):
        objects, errors = read_jsonl_output(self.write('{"a": 1}\nnot json\n{"b": 2}\n'))
        self.assertEqual(objects, [{'a': 1}, {'b': 2}])
        self.assertEqual(errors, [{'type': 'InvalidLine', 'line': 2}])

    def test_truncated_last_line_is_one_bad_line(self):
        objects, errors = read_jsonl_output(self.write('{"a": 1}\n{"b": 2, "c'))
        self.assertEqual(objects, [{'a': 1}])
        self.assertEqual(errors, [{'type': 'InvalidLine', 'line': 2}])

    def test_lines_that_are_not_objects_are_reported(self):
        objects, errors = read_jsonl_output(self.write('[1, 2]\n"text"\n5\nnull\n{"a": 1}\n'))
        self.assertEqual(objects, [{'a': 1}])
        self.assertEqual([e['line'] for e in errors], [1, 2, 3, 4])
        self.assertTrue(all(e['type'] == 'InvalidLine' for e in errors))

    def test_invalid_utf8_is_one_bad_line(self):
        objects, errors = read_jsonl_output(self.write(b'{"a": 1}\n\xff\xfe{"b": 2}\n{"c": 3}\n'))
        self.assertEqual(objects, [{'a': 1}, {'c': 3}])
        self.assertEqual(errors, [{'type': 'InvalidLine', 'line': 2}])

    def test_deep_nesting_does_not_crash_the_read(self):
        deep = '[' * 100000 + '\n' + '{"a":' * 100000 + '\n{"ok": 1}\n'
        objects, errors = read_jsonl_output(self.write(deep))
        self.assertEqual(objects, [{'ok': 1}])
        self.assertEqual([e['line'] for e in errors], [1, 2])

    def test_json_loads_gets_text_not_bytes(self):
        with patch('main_app.tool_runner.json.loads', return_value={}) as loads:
            read_jsonl_output(self.write('{"a": 1}\n'))
        self.assertIsInstance(loads.call_args.args[0], str)

    @override_settings(MAX_TOOL_OUTPUT_LINES=3)
    def test_line_cap_keeps_the_first_lines_and_reports_the_rest(self):
        text = ''.join('{"n": %d}\n' % n for n in range(5))
        objects, errors = read_jsonl_output(self.write(text))
        self.assertEqual(objects, [{'n': 0}, {'n': 1}, {'n': 2}])
        self.assertEqual(errors, [{'type': 'TooManyLines', 'line': 3}])

    @override_settings(MAX_TOOL_OUTPUT_LINES=3)
    def test_line_cap_is_applied_before_splitting(self):
        class SpyBytes(bytes):
            calls = []

            def split(self, sep=None, maxsplit=-1):
                self.calls.append((sep, maxsplit))
                return super().split(sep, maxsplit)

        with patch('main_app.tool_runner._read_output_bytes', return_value=SpyBytes(b'{"n": 1}\n' * 10)):
            read_jsonl_output(self.base / 'unused')
        self.assertEqual(SpyBytes.calls, [(b'\n', 3)])

    @override_settings(MAX_TOOL_OUTPUT_LINES=3)
    def test_exactly_the_cap_is_not_too_many(self):
        objects, errors = read_jsonl_output(self.write('{"n": 1}\n{"n": 2}\n{"n": 3}\n'))
        self.assertEqual(len(objects), 3)
        self.assertEqual(errors, [])

    def test_symlink_is_rejected_and_never_read(self):
        secret = self.write('{"leak": 1}\n')
        link = self.base / 'link.jsonl'
        try:
            os.symlink(secret, link)
        except OSError:
            self.skipTest('this system cannot create symlinks')
        with patch('main_app.tool_runner.json.loads') as loads:
            with self.assertRaises(ToolError) as caught:
                read_jsonl_output(link)
        self.assertEqual(caught.exception.code, 'SD-TOOL-OUTPUT-UNSAFE')
        loads.assert_not_called()

    @override_settings(MAX_TOOL_OUTPUT_BYTES=10)
    def test_oversized_file_is_rejected(self):
        with self.assertRaises(ToolError) as caught:
            read_jsonl_output(self.write('{"a": 1}\n{"b": 2}\n'))
        self.assertEqual(caught.exception.code, 'SD-TOOL-OUTPUT-SIZE')

    def test_missing_file_and_directory_are_rejected(self):
        with self.assertRaises(ToolError) as caught:
            read_jsonl_output(self.base / 'nope.jsonl')
        self.assertEqual(caught.exception.code, 'SD-TOOL-OUTPUT-MISSING')
        with self.assertRaises(ToolError) as caught:
            read_jsonl_output(self.base)
        self.assertEqual(caught.exception.code, 'SD-TOOL-OUTPUT-UNSAFE')

    def test_no_line_text_or_path_in_errors_or_logs(self):
        secret = 'SECRET-TOKEN-123'
        path = self.write(('{"a": "%s"\n["%s"]\n' % (secret, secret)).encode() + b'\xff' + secret.encode() + b'\n')
        with self.assertNoLogs():
            objects, errors = read_jsonl_output(path)
        self.assertEqual(len(errors), 3)
        self.assertNotIn(secret, str(errors))
        self.assertNotIn(str(self.base), str(errors))
        self.assertEqual(set(errors[0]), {'type', 'line'})

    def test_read_json_output_still_reads_one_object(self):
        self.assertEqual(read_json_output(self.write('{"a": 1}')), {'a': 1})
        with self.assertRaises(ToolError) as caught:
            read_json_output(self.write('[1]'))
        self.assertEqual(caught.exception.code, 'SD-TOOL-OUTPUT-JSON')


class ReadTextOutputTests(SimpleTestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)

    def write(self, content):
        path = self.base / 'out.txt'
        path.write_bytes(content if isinstance(content, bytes) else content.encode())
        return path

    def test_normal_file_returns_lines_and_skips_blanks(self):
        lines, errors = read_text_output(self.write('/a: Eicar FOUND\r\n\n  \r\n/b: Other FOUND\n\nSummary\n'))
        self.assertEqual(lines, ['/a: Eicar FOUND', '/b: Other FOUND', 'Summary'])
        self.assertEqual(errors, [])

    def test_empty_file(self):
        self.assertEqual(read_text_output(self.write(b'')), ([], []))

    def test_bad_utf8_is_replaced(self):
        lines, errors = read_text_output(self.write(b'/a\xff: Sig FOUND\n'))
        self.assertEqual(lines, ['/a\ufffd: Sig FOUND'])
        self.assertEqual(errors, [])

    def test_nul_bytes_are_removed(self):
        lines, _ = read_text_output(self.write(b'/a\x00b: Si\x00g FOUND\n\x00\n'))
        self.assertEqual(lines, ['/ab: Sig FOUND'])

    def test_bare_cr_stays_in_the_line(self):
        lines, _ = read_text_output(self.write(b'a\rb\n'))
        self.assertEqual(lines, ['a\rb'])

    @override_settings(MAX_TOOL_OUTPUT_LINE_BYTES=10)
    def test_long_line_is_dropped_and_reported_by_number(self):
        lines, errors = read_text_output(self.write('ok1\n' + 'x' * 11 + '\nok2\n'))
        self.assertEqual(lines, ['ok1', 'ok2'])
        self.assertEqual(errors, [{'type': 'LineTooLong', 'line': 2}])

    @override_settings(MAX_TOOL_OUTPUT_LINE_BYTES=10)
    def test_line_of_exactly_the_cap_is_kept(self):
        lines, errors = read_text_output(self.write('x' * 10 + '\r\n'))
        self.assertEqual(lines, ['x' * 10])
        self.assertEqual(errors, [])

    @override_settings(MAX_TOOL_OUTPUT_LINE_BYTES=10)
    def test_line_length_is_measured_in_bytes(self):
        lines, errors = read_text_output(self.write('é' * 6 + '\n'))   # 6 characters, 12 bytes
        self.assertEqual(lines, [])
        self.assertEqual(errors, [{'type': 'LineTooLong', 'line': 1}])

    @override_settings(MAX_TOOL_OUTPUT_LINE_BYTES=10)
    def test_nul_padding_does_not_hide_or_inflate_a_line(self):
        lines, errors = read_text_output(self.write(b'a\x00' * 8 + b'\n'))   # 16 bytes, 8 after NUL removal
        self.assertEqual(lines, ['a' * 8])
        self.assertEqual(errors, [])

    @override_settings(MAX_TOOL_OUTPUT_LINES=3)
    def test_line_cap_keeps_the_first_lines_and_reports_the_rest(self):
        lines, errors = read_text_output(self.write('a\nb\nc\nd\ne\n'))
        self.assertEqual(lines, ['a', 'b', 'c'])
        self.assertEqual(errors, [{'type': 'TooManyLines', 'line': 3}])

    @override_settings(MAX_TOOL_OUTPUT_LINES=3)
    def test_line_cap_is_applied_before_splitting(self):
        class SpyBytes(bytes):
            calls = []

            def replace(self, old, new, count=-1):
                return SpyBytes(super().replace(old, new, count))

            def split(self, sep=None, maxsplit=-1):
                self.calls.append((sep, maxsplit))
                return super().split(sep, maxsplit)

        with patch('main_app.tool_runner._read_output_bytes', return_value=SpyBytes(b'a\n' * 10)):
            read_text_output(self.base / 'unused')
        self.assertEqual(SpyBytes.calls, [(b'\n', 3)])

    @override_settings(MAX_TOOL_OUTPUT_LINES=3)
    def test_exactly_the_cap_is_not_too_many(self):
        for text in ('a\nb\nc\n', 'a\nb\nc'):
            lines, errors = read_text_output(self.write(text))
            self.assertEqual(lines, ['a', 'b', 'c'])
            self.assertEqual(errors, [])

    def test_symlink_is_rejected_and_never_read(self):
        secret = self.write('secret\n')
        link = self.base / 'link.txt'
        try:
            os.symlink(secret, link)
        except OSError:
            self.skipTest('this system cannot create symlinks')
        with self.assertRaises(ToolError) as caught:
            read_text_output(link)
        self.assertEqual(caught.exception.code, 'SD-TOOL-OUTPUT-UNSAFE')

    @override_settings(MAX_TOOL_OUTPUT_BYTES=10)
    def test_oversized_file_is_rejected(self):
        with self.assertRaises(ToolError) as caught:
            read_text_output(self.write('a' * 11))
        self.assertEqual(caught.exception.code, 'SD-TOOL-OUTPUT-SIZE')

    def test_missing_file_and_directory_are_rejected(self):
        with self.assertRaises(ToolError) as caught:
            read_text_output(self.base / 'nope.txt')
        self.assertEqual(caught.exception.code, 'SD-TOOL-OUTPUT-MISSING')
        with self.assertRaises(ToolError) as caught:
            read_text_output(self.base)
        self.assertEqual(caught.exception.code, 'SD-TOOL-OUTPUT-UNSAFE')

    @override_settings(MAX_TOOL_OUTPUT_LINE_BYTES=20, MAX_TOOL_OUTPUT_LINES=2)
    def test_no_line_text_or_path_in_errors_or_logs(self):
        secret = 'SECRET-TOKEN-123'
        path = self.write(f'{secret}{secret}\nok\n{secret}\n')
        with self.assertNoLogs():
            lines, errors = read_text_output(path)
        self.assertEqual({e['type'] for e in errors}, {'LineTooLong', 'TooManyLines'})
        self.assertNotIn(secret, str(errors))
        self.assertNotIn(str(self.base), str(errors))
        self.assertEqual(set(errors[0]), {'type', 'line'})

    def test_json_readers_are_unchanged(self):
        self.assertEqual(read_json_output(self.write('{"a": 1}')), {'a': 1})
        self.assertEqual(read_jsonl_output(self.write('{"a": 1}\n{"b": 2}\n')), ([{'a': 1}, {'b': 2}], []))


@skipUnless(shutil.which('docker') and settings.SCAN_RUNNER == 'docker'
            and Path(settings.SEMGREP_RULES_PATH).is_file(),
            'needs Docker, SCAN_RUNNER=docker and infra/semgrep/p-default.yml')
class ToolRunnerDockerTests(SimpleTestCase):
    def test_real_semgrep_run_on_a_tiny_project(self):
        with TemporaryDirectory() as tmp:
            workdir = Path(tmp) / 'ws' / '9'
            (workdir / 'code').mkdir(parents=True)
            (workdir / 'code' / 'app.py').write_text('print("hello")\n')
            user = f'{os.getuid()}:{os.getgid()}' if hasattr(os, 'getuid') else '1000:1000'
            with override_settings(SCAN_WORKSPACE=str(Path(tmp) / 'ws'), TOOL_RUN_USER=user):
                result = run_tool_container(SimpleNamespace(tool='semgrep', timeout_seconds=300), workdir)
            if result.error_code == 'SD-TOOL-IMAGE':
                self.skipTest('the pinned Semgrep image is not pulled on this machine')
            self.assertTrue(result.ok, result.error_message)
            self.assertIsInstance(read_json_output(result.output_path)['results'], list)


FIXTURE = Path(__file__).resolve().parent / 'fixtures' / 'semgrep_sample.json'


def semgrep_result(**over):
    result = {
        'check_id': 'rules.python.lang.eval-detected',
        'path': '/src/target/app/main.py',
        'start': {'line': 7, 'col': 1},
        'end': {'line': 7, 'col': 9},
        'extra': {'message': 'Avoid eval', 'severity': 'ERROR',
                  'metadata': {'cwe': ['CWE-95: Eval Injection']}},
    }
    result.update(over)
    return result


class SemgrepParserTests(SimpleTestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)

    def parse(self, data):
        path = self.base / 'semgrep.json'
        path.write_text(json.dumps(data))
        return parse_semgrep(path)

    def test_fixture_gives_six_findings(self):
        findings, errors = parse_semgrep(FIXTURE)
        self.assertEqual(len(findings), 6)
        self.assertEqual({f['tool'] for f in findings}, {'semgrep'})
        first, raw = findings[0], json.loads(FIXTURE.read_text())['results'][0]
        self.assertEqual(first['rule_id'], raw['check_id'])
        vulnerability_class = raw['extra']['metadata'].get('vulnerability_class')
        expected_title = vulnerability_class[0] if vulnerability_class else raw['check_id'].rsplit('.', 1)[-1]
        self.assertEqual(first['title'], expected_title)
        self.assertEqual(first['line'], raw['start']['line'])
        self.assertEqual(first['description'], raw['extra']['message'][:1000])
        self.assertEqual(first['cve'], '')
        self.assertEqual(set(first), {'tool', 'rule_id', 'title', 'severity', 'cwe', 'cwes',
                                      'cve', 'file', 'line', 'description'})

    def test_severity_mapping(self):
        findings, _ = parse_semgrep(FIXTURE)
        self.assertEqual(sorted(f['severity'] for f in findings),
                         ['high', 'high', 'info', 'info', 'medium', 'medium'])

    def test_cwe_handling(self):
        findings, _ = parse_semgrep(FIXTURE)
        self.assertEqual(findings[0]['cwe'], 'CWE-89')
        self.assertTrue(any(len(f['cwes']) > 1 for f in findings))
        for f in findings:
            self.assertEqual(f['cwe'], f['cwes'][0] if f['cwes'] else '')
        self.assertTrue(any(f['cwes'] == [] and f['cwe'] == '' for f in findings))
        meta = {'cwe': 'CWE-79: XSS'}
        findings, _ = self.parse({'results': [semgrep_result(extra={'message': 'm', 'severity': 'ERROR', 'metadata': meta})]})
        self.assertEqual(findings[0]['cwes'], ['CWE-79'])

    def test_paths_are_relative(self):
        findings, _ = parse_semgrep(FIXTURE)
        for f in findings:
            self.assertFalse(f['file'].startswith('/'))
            self.assertNotIn('/src/target', f['file'])
        findings, errors = self.parse({'results': [
            semgrep_result(path='/etc/passwd'), semgrep_result(path='/src/target/../x.py'),
            semgrep_result(path='/src/target/ok.py')]})
        self.assertEqual([f['file'] for f in findings], ['ok.py'])
        self.assertEqual([e['type'] for e in errors], ['MalformedResult'] * 2)

    def test_long_values_are_clipped(self):
        extra = {'message': 'm' * 20000, 'severity': 'ERROR', 'metadata': {}}
        findings, _ = self.parse({'results': [semgrep_result(
            check_id='a' * 1000, path='/src/target/' + 'p' * 5000, extra=extra)]})
        f = findings[0]
        self.assertEqual(len(f['rule_id']), 255)
        self.assertEqual(len(f['title']), 255)
        self.assertEqual(len(f['file']), 500)
        self.assertEqual(len(f['description']), 1000)

    def test_no_source_code_is_stored(self):
        marker = 'SECRET_SOURCE_MARKER'
        extra = {'message': 'ok', 'severity': 'ERROR', 'lines': marker, 'fingerprint': marker,
                 'metavars': {'$X': {'abstract_content': marker}}, 'metadata': {}}
        findings, _ = self.parse({'results': [semgrep_result(extra=extra)]})
        self.assertNotIn(marker, json.dumps(findings))
        data = json.loads(FIXTURE.read_text())
        _, errors = parse_semgrep(FIXTURE)
        self.assertEqual(len(errors), len(data['errors']))
        for error in errors:
            self.assertEqual(set(error), {'type', 'path', 'message'})
            self.assertEqual(error['message'], 'Semgrep reported a tool error.')
        for raw in data['errors']:
            self.assertNotIn(raw['message'][:40], json.dumps(errors))

    def test_malformed_results_become_errors(self):
        valid = semgrep_result()
        findings, errors = self.parse({'results': [1, {}, {'check_id': 'x'}, valid]})
        self.assertEqual(len(findings), 1)
        self.assertEqual({e['type'] for e in errors}, {'MalformedResult'})
        self.assertTrue(all(e['message'] == 'The Semgrep result could not be parsed.' for e in errors))
        self.assertTrue(all(set(e) == {'type', 'path', 'message'} for e in errors))

    def test_empty_and_odd_shapes(self):
        self.assertEqual(self.parse({'results': [], 'errors': []}), ([], []))
        self.assertEqual(self.parse({}), ([], []))
        self.assertEqual(self.parse({'results': 'no', 'errors': 5}), ([], []))
        _, errors = self.parse({'errors': [{'type': ['PartialParsing', ['x']], 'path': '/src/target/a.js',
                                            'message': 'code here'}, 7]})
        self.assertEqual(errors, [{'type': 'SemgrepError', 'path': 'a.js',
                                   'message': 'Semgrep reported a tool error.'},
                                  {'type': 'SemgrepError', 'path': '',
                                   'message': 'Semgrep reported a tool error.'}])

    def test_too_many_errors_are_capped(self):
        _, errors = self.parse({'errors': [{'type': 'X'}] * 500})
        self.assertEqual(len(errors), 201)
        self.assertEqual(errors[-1], {'type': 'TooManyErrors', 'path': '',
                                      'message': 'Additional errors were omitted.'})

    def test_nul_is_removed(self):
        findings, _ = self.parse({'results': [semgrep_result(check_id='a\x00b.c\x00d')]})
        self.assertEqual(findings[0]['rule_id'], 'ab.cd')
        self.assertEqual(findings[0]['title'], 'cd')

    def test_unsafe_or_bad_file_raises(self):
        bad = self.base / 'bad.json'
        bad.write_text('not json')
        with self.assertRaises(ToolError):
            parse_semgrep(bad)
        with self.assertRaises(ToolError):
            parse_semgrep(self.base / 'missing.json')
        link = self.base / 'link.json'
        try:
            os.symlink(FIXTURE, link)
        except OSError:
            return
        with self.assertRaises(ToolError):
            parse_semgrep(link)


class FakeRunnerTests(SimpleTestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name).resolve()   # tool_runner resolves paths (8.3 short TEMP names on Windows)
        self.workspace = self.base / 'ws'
        self.workdir = self.workspace / '5'
        (self.workdir / 'code').mkdir(parents=True)
        override = override_settings(
            SCAN_WORKSPACE=str(self.workspace), SCAN_RUNNER='fake', DEBUG=True,
            ALLOW_FAKE_RUNNER=False, SEMGREP_RULES_PATH=str(self.base / 'missing.yml'),
            TOOL_RUN_USER='0:0')
        override.enable()
        self.addCleanup(override.disable)
        self.rule = SimpleNamespace(tool='semgrep', timeout_seconds=60)

    def run_fake(self, rule=None, workdir=None):
        with patch('main_app.tool_runner.docker.from_env', side_effect=AssertionError('docker used')) as env:
            result = run_tool(rule or self.rule, workdir or self.workdir)
        env.assert_not_called()
        return result

    def test_fake_run_copies_the_fixture_without_docker(self):
        result = self.run_fake()
        self.assertTrue(result.ok)
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.output_path, self.workdir / 'out' / 'semgrep.json')
        self.assertEqual(result.output_path.read_bytes(), FIXTURE.read_bytes())
        findings, _ = parse_semgrep(result.output_path)
        self.assertEqual(len(findings), 6)

    def test_new_tools_copy_their_own_small_sample_without_docker_or_tool_data(self):
        fixtures = FIXTURE.parent
        for tool, name, sample in (('trufflehog', 'trufflehog.jsonl', 'trufflehog_sample.jsonl'),
                                   ('trivy', 'trivy.json', 'trivy_sample.json'),
                                   ('clamav', 'clamav.log', 'clamav_sample.txt')):
            with self.subTest(tool=tool):
                result = self.run_fake(rule=SimpleNamespace(tool=tool, timeout_seconds=60))
                self.assertTrue(result.ok, result.error_message)
                self.assertEqual(result.output_path, self.workdir / 'out' / name)
                self.assertEqual(result.output_path.read_bytes(), (fixtures / sample).read_bytes())
                self.assertLess((fixtures / sample).stat().st_size, 20 * 1024)
                text = result.output_path.read_text(encoding='utf-8')
                self.assertNotIn('/pwd/', text)       # paths look like a real run: /src/target/...
                self.assertNotIn('/scan/', text)
        objects, errors = read_jsonl_output(fixtures / 'trufflehog_sample.jsonl')
        self.assertEqual((len(objects), errors), (7, []))
        lines, errors = read_text_output(fixtures / 'clamav_sample.txt')
        self.assertEqual((sum(line.endswith(' FOUND') for line in lines), errors), (2, []))

    def test_bad_runner_name_is_refused(self):
        for name in ('podman', ''):
            with override_settings(SCAN_RUNNER=name):
                result = self.run_fake()
            self.assertFalse(result.ok)
            self.assertEqual(result.error_code, 'SD-TOOL-CONFIG')
        self.assertFalse((self.workdir / 'out').exists())

    def test_workdir_outside_the_workspace_is_refused(self):
        outside = self.base / 'other' / '5'
        (outside / 'code').mkdir(parents=True)
        result = self.run_fake(workdir=outside)
        self.assertEqual(result.error_code, 'SD-TOOL-PATH')
        self.assertFalse((outside / 'out').exists())

    def test_out_dir_is_fresh(self):
        (self.workdir / 'out').mkdir()
        (self.workdir / 'out' / 'old.txt').write_text('old')
        self.assertTrue(self.run_fake().ok)
        self.assertFalse((self.workdir / 'out' / 'old.txt').exists())

    def test_refused_when_debug_is_off(self):
        with override_settings(DEBUG=False):
            result = self.run_fake()
        self.assertFalse(result.ok)
        self.assertEqual(result.error_code, 'SD-TOOL-CONFIG')
        self.assertIn('disabled', result.error_message)
        self.assertFalse((self.workdir / 'out').exists())

    def test_allowed_when_debug_is_off_but_explicitly_allowed(self):
        with override_settings(DEBUG=False, ALLOW_FAKE_RUNNER=True):
            self.assertTrue(self.run_fake().ok)

    def test_unsupported_tool(self):
        result = self.run_fake(rule=SimpleNamespace(tool='bandit', timeout_seconds=60))
        self.assertEqual(result.error_code, 'SD-TOOL-UNSUPPORTED')

    def test_missing_fixture_has_its_own_message(self):
        with patch('main_app.tool_runner.FAKE_FIXTURE', self.base / 'nope.json'):
            result = self.run_fake()
        self.assertEqual(result.error_code, 'SD-TOOL-CONFIG')
        self.assertIn('The sample scan file is missing.', result.error_message)
        self.assertNotIn(str(self.base), result.error_message)

    def test_docker_runner_is_dispatched_once(self):
        sentinel = object()
        with override_settings(SCAN_RUNNER='docker'), \
                patch('main_app.tool_runner.run_tool_container', return_value=sentinel) as run:
            result = run_tool(self.rule, self.workdir)
        self.assertIs(result, sentinel)
        run.assert_called_once_with(self.rule, self.workdir)


class SaveFindingsTests(TestCase):
    def setUp(self):
        owner = get_user_model().objects.create_user('owner', password=PW)
        project = Project.objects.create(owner=owner, name='Mine', description='d', zip_file='p/a.zip')
        self.scan = Scan.objects.create(project=project)
        self.scan2 = Scan.objects.create(project=project)

    def finding(self, n=1, severity='high', **over):
        data = {'rule_id': f'rule.{n}', 'title': f'title {n}', 'severity': severity, 'cwe': 'CWE-89',
                'cwes': ['CWE-89'], 'cve': '', 'file': f'a{n}.py', 'line': n, 'description': 'd',
                'tool': 'ignored', 'scan': 'ignored', 'status': 'fixed'}
        data.update(over)
        return data

    def test_rows_are_created(self):
        result = save_findings(self.scan, 'semgrep', [self.finding(1), self.finding(2, 'low')])
        self.assertEqual((result.saved, result.dropped), (2, 0))
        row = Finding.objects.get(scan=self.scan, rule_id='rule.1')
        self.assertEqual((row.tool, row.severity, row.file, row.line, row.cwes, row.status),
                         ('semgrep', 'high', 'a1.py', 1, ['CWE-89'], 'open'))

    def test_saving_twice_does_not_duplicate(self):
        for _ in range(2):
            save_findings(self.scan, 'semgrep', [self.finding(1), self.finding(2)])
        self.assertEqual(Finding.objects.filter(scan=self.scan).count(), 2)

    def test_other_tool_and_other_scan_are_untouched(self):
        save_findings(self.scan, 'bandit', [self.finding(1)])
        save_findings(self.scan2, 'semgrep', [self.finding(2)])
        save_findings(self.scan, 'semgrep', [self.finding(3)])
        save_findings(self.scan, 'semgrep', [])
        self.assertEqual(Finding.objects.filter(scan=self.scan, tool='bandit').count(), 1)
        self.assertEqual(Finding.objects.filter(scan=self.scan2, tool='semgrep').count(), 1)
        self.assertEqual(Finding.objects.filter(scan=self.scan, tool='semgrep').count(), 0)

    def test_cap_keeps_the_most_severe(self):
        findings = [self.finding(1, 'info'), self.finding(2, 'high'), self.finding(3, 'critical'),
                    self.finding(4, 'low'), self.finding(5, 'medium')]
        with override_settings(MAX_FINDINGS_PER_TOOL=3), self.assertLogs('main_app.finding_store', 'WARNING'):
            result = save_findings(self.scan, 'semgrep', findings)
        self.assertEqual((result.saved, result.dropped), (3, 2))
        self.assertEqual(set(Finding.objects.values_list('severity', flat=True)),
                         {'critical', 'high', 'medium'})

    def test_failed_insert_keeps_the_old_rows(self):
        save_findings(self.scan, 'semgrep', [self.finding(1)])
        with patch('main_app.finding_store.Finding.objects.bulk_create', side_effect=RuntimeError('boom')):
            with self.assertRaises(RuntimeError):
                save_findings(self.scan, 'semgrep', [self.finding(2)])
        self.assertEqual(list(Finding.objects.values_list('rule_id', flat=True)), ['rule.1'])


class SemgrepParserHostileTests(SimpleTestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def parse(self, results):
        path = Path(self.tmp.name) / 'semgrep.json'
        path.write_text(json.dumps({'results': results}))
        return parse_semgrep(path)

    def test_paths_going_up_or_absolute_become_errors(self):
        findings, errors = self.parse([semgrep_result(path='../../etc/passwd'),
                                       semgrep_result(path='/etc/passwd'),
                                       semgrep_result(path='/src/target/../../etc/passwd')])
        self.assertEqual(findings, [])
        self.assertEqual([e['type'] for e in errors], ['MalformedResult'] * 3)
        self.assertNotIn('passwd', json.dumps(errors))

    def test_backslash_paths_are_normalized_and_checked(self):
        findings, errors = self.parse([semgrep_result(path=r'\src\target\app\main.py')])
        self.assertEqual(errors, [])
        self.assertEqual(findings[0]['file'], 'app/main.py')

        findings, errors = self.parse([semgrep_result(path=r'/src/target/..\..\etc\passwd')])
        self.assertEqual(findings, [])
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0]['path'], '')

    def test_nul_in_rule_id_is_removed(self):
        findings, _ = self.parse([semgrep_result(check_id='a\x00b.c\x00d')])
        self.assertEqual(findings[0]['rule_id'], 'ab.cd')

    def test_non_text_message_becomes_empty_description(self):
        extra = {'message': {'a': 'b'}, 'severity': 'ERROR', 'metadata': {}}
        findings, errors = self.parse([semgrep_result(extra=extra)])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]['description'], '')
        self.assertEqual(errors, [])

    def test_huge_line_number_becomes_none(self):
        findings, _ = self.parse([semgrep_result(start={'line': 99999999999}),
                                  semgrep_result(start={'line': 2147483647}),
                                  semgrep_result(start={'line': 2147483648})])
        self.assertEqual([f['line'] for f in findings], [None, 2147483647, None])

    def test_severity_names(self):
        words = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'ERROR', 'WARNING', 'INFO', 'weird', None]
        results = [semgrep_result(extra={'message': 'm', 'severity': w, 'metadata': {}}) for w in words]
        findings, _ = self.parse(results)
        self.assertEqual([f['severity'] for f in findings],
                         ['critical', 'high', 'medium', 'low', 'high', 'medium', 'info', 'info', 'info'])


class ScanEnvMixin:
    """Temp media + workspace, fake runner on, one project with a small real ZIP."""

    def setup_env(self, zip_entries=None):
        self.enterContext(patch("main_app.tasks.generate_scan_summary.delay"))
        self.enterContext(patch("main_app.tasks.summarize_scan", return_value=""))
        media = self.enterContext(TemporaryDirectory())
        workspace = self.enterContext(TemporaryDirectory())
        self.enterContext(override_settings(MEDIA_ROOT=media, SCAN_WORKSPACE=workspace,
                                            SCAN_RUNNER='fake', DEBUG=True, ALLOW_FAKE_RUNNER=False))
        os.makedirs(Path(media) / 'projects')
        make_zip(Path(media) / 'projects' / 'demo.zip',
                 zip_entries or {'app/main.py': b'print(1)\n'})
        self.owner = User.objects.create_user('scan-owner', password=PW)
        self.project = Project.objects.create(owner=self.owner, name='Demo', description='d',
                                              zip_file='projects/demo.zip')

    def make_rule(self, tool='semgrep', level='basic', enabled=True, min_severity='medium', timeout=300):
        return ScanRule.objects.create(tool=tool, level=level, enabled=enabled,
                                       min_severity=min_severity, timeout_seconds=timeout)

    def run_new_scan(self, level='basic'):
        scan = Scan.objects.create(project=self.project, level=level)
        run_scan.run(scan.pk)
        scan.refresh_from_db()
        return scan

    def assertWorkspaceGone(self, scan):
        self.assertFalse(workspace_path(scan.pk).exists())


class RunScanWiringTests(ScanEnvMixin, TestCase):
    def setUp(self):
        self.setup_env()

    def test_happy_path_basic(self):
        self.make_rule()
        scan = self.run_new_scan()
        self.assertEqual((scan.status, scan.error), ('completed', ''))
        self.assertEqual(Finding.objects.filter(scan=scan).count(), 4)
        self.assertEqual(sorted(Finding.objects.filter(scan=scan).values_list('severity', flat=True)),
                         ['high', 'high', 'medium', 'medium'])
        entry = scan.tool_runs['tools']['semgrep']
        self.assertEqual({k: entry[k] for k in ('status', 'saved', 'dropped_by_cap',
                                                'filtered_by_min_severity', 'level', 'min_severity', 'timeout')},
                         {'status': 'completed', 'saved': 4, 'dropped_by_cap': 0,
                          'filtered_by_min_severity': 2, 'level': 'basic', 'min_severity': 'medium',
                          'timeout': 300})
        self.assertEqual(len(entry['parse_errors']), 3)
        self.assertIn('ignored', scan.tool_runs['coverage'])
        self.assertTrue(scan.tool_runs['notes'])
        self.assertWorkspaceGone(scan)
        self.assertTrue(Report.objects.filter(scan=scan).exists())

    def test_malicious_zip_fails_the_scan(self):
        make_zip(Path(settings.MEDIA_ROOT) / 'projects' / 'demo.zip', {'../evil.py': b'x'})
        self.make_rule()
        scan = self.run_new_scan()
        self.assertEqual(scan.status, 'failed')
        self.assertIn('SD-ZIP-PATH', scan.error)
        self.assertEqual(Finding.objects.filter(scan=scan).count(), 0)
        self.assertWorkspaceGone(scan)

    def test_no_enabled_rule_fails(self):
        scan = self.run_new_scan()
        self.assertEqual(scan.status, 'failed')
        self.assertEqual(scan.error, 'No scan rule is enabled for this level.')
        self.make_rule(enabled=False)
        scan = self.run_new_scan()
        self.assertEqual(scan.error, 'No scan rule is enabled for this level.')

    def test_missing_zip_file_fails(self):
        (Path(settings.MEDIA_ROOT) / 'projects' / 'demo.zip').unlink()
        self.make_rule()
        scan = self.run_new_scan()
        self.assertEqual((scan.status, scan.error), ('failed', 'The uploaded ZIP file is missing.'))

    def test_the_only_tool_timing_out_fails_the_scan(self):
        self.make_rule()
        failed = ToolRunResult(ok=False, error_code='SD-TOOL-TIMEOUT',
                               error_message='Scan failed (SD-TOOL-TIMEOUT). The scan took too long.')
        with patch('main_app.tasks.run_tool', return_value=failed):
            scan = self.run_new_scan()
        self.assertEqual(scan.status, 'failed')
        self.assertEqual(scan.error, failed.error_message)
        self.assertEqual(scan.error.count('Scan failed'), 1)
        self.assertEqual(scan.error.count('SD-TOOL-TIMEOUT'), 1)
        self.assertEqual(Finding.objects.filter(scan=scan).count(), 0)
        entry = scan.tool_runs['tools']['semgrep']
        self.assertEqual((entry['status'], entry['error_code'], entry['message']),
                         ('timed_out', 'SD-TOOL-TIMEOUT', 'The scan took too long.'))
        self.assertWorkspaceGone(scan)

    def test_parser_tool_error_has_the_code_once(self):
        self.make_rule()
        def bad_parser(path):
            raise ToolError('SD-TOOL-OUTPUT-JSON', 'The tool result is not valid JSON.')
        with patch.dict(tasks.PARSERS, {'semgrep': bad_parser}):
            scan = self.run_new_scan()
        self.assertEqual(scan.status, 'failed')
        self.assertEqual(scan.error.count('Scan failed'), 1)
        self.assertEqual(scan.error.count('SD-TOOL-OUTPUT-JSON'), 1)
        self.assertIn('not valid JSON', scan.error)
        self.assertEqual(scan.tool_runs['tools']['semgrep']['error_code'], 'SD-TOOL-OUTPUT-JSON')
        self.assertWorkspaceGone(scan)

    def test_reader_limits_mark_the_tool_incomplete(self):
        self.make_rule()
        for errors, incomplete in (([{'type': 'TooManyLines', 'line': 5}], True),
                                   ([{'type': 'InvalidLine', 'line': 1}, {'type': 'LineTooLong', 'line': 2}], True),
                                   ([{'type': 'InvalidLine', 'line': 1}], False),
                                   ([], False)):
            with self.subTest(errors=errors), \
                    patch.dict(tasks.PARSERS, {'semgrep': lambda path, e=errors: ([], e)}):
                scan = self.run_new_scan()
            entry = scan.tool_runs['tools']['semgrep']
            self.assertEqual(entry['status'], 'completed')
            self.assertEqual(entry.get('incomplete', False), incomplete)
            self.assertEqual(entry['parse_errors'], errors)
            self.assertEqual(scan.status, 'partial' if incomplete else 'completed')
            self.assertEqual(scan.error, 'Partial scan: semgrep incomplete.' if incomplete else '')

    def test_fake_runner_refused_when_debug_is_off(self):
        self.make_rule()
        with override_settings(DEBUG=False):
            scan = self.run_new_scan()
        self.assertEqual(scan.status, 'failed')
        self.assertIn('SD-TOOL-CONFIG', scan.error)
        self.assertEqual(Finding.objects.filter(scan=scan).count(), 0)

    def test_level_selection(self):
        self.make_rule(level='basic')
        self.make_rule(level='advanced', min_severity='info')
        self.make_rule(tool='trivy', level='advanced', enabled=False)
        calls = []

        def spy(rule, workdir):
            calls.append((rule.tool, rule.level))
            return tool_runner.run_tool(rule, workdir)

        with patch('main_app.tasks.run_tool', side_effect=spy):
            self.run_new_scan('basic')
            self.assertEqual(calls, [('semgrep', 'basic')])
            calls.clear()
            scan = self.run_new_scan('advanced')
        self.assertEqual(calls, [('semgrep', 'advanced')])
        self.assertEqual(set(scan.tool_runs['tools']), {'semgrep'})

    def test_enabled_tool_without_runner_is_skipped_and_scan_fails_if_alone(self):
        self.make_rule(tool='nuclei', level='advanced', min_severity='info')
        scan = self.run_new_scan('advanced')
        self.assertEqual(scan.status, 'failed')
        self.assertEqual(scan.error, 'No scan tool is available for this level.')
        entry = scan.tool_runs['tools']['nuclei']
        self.assertEqual((entry['status'], entry['reason']), ('skipped', 'no parser yet'))
        self.assertWorkspaceGone(scan)

    def test_completed_scan_keeps_the_skipped_entry(self):
        self.make_rule()
        self.make_rule(tool='nuclei')
        scan = self.run_new_scan()
        self.assertEqual((scan.status, scan.error), ('completed', ''))
        self.assertEqual(scan.tool_runs['tools']['semgrep']['status'], 'completed')
        entry = scan.tool_runs['tools']['nuclei']
        self.assertEqual((entry['status'], entry['reason']), ('skipped', 'no parser yet'))

    def test_rerun_after_a_crash_does_not_duplicate_findings(self):
        self.make_rule()
        scan = self.run_new_scan()
        self.assertEqual(Finding.objects.filter(scan=scan).count(), 4)
        Scan.objects.filter(pk=scan.pk).update(status='running')
        run_scan.run(scan.pk)
        self.assertEqual(Finding.objects.filter(scan=scan).count(), 4)

    def test_unexpected_exception_gives_generic_error_and_cleans_up(self):
        self.make_rule()
        with patch('main_app.tasks.run_tool', side_effect=RuntimeError('secret /srv/x')), \
                self.assertLogs('main_app.tasks', 'ERROR'):
            scan = self.run_new_scan()
        self.assertEqual((scan.status, scan.error), ('failed', tasks.GENERIC_ERROR))
        self.assertNotIn('secret', scan.error)
        self.assertWorkspaceGone(scan)

    def test_soft_time_limit_fails_and_cleans_up(self):
        self.make_rule()
        with patch('main_app.tasks.run_tool', side_effect=SoftTimeLimitExceeded()):
            scan = self.run_new_scan()
        self.assertEqual((scan.status, scan.error), ('failed', 'Scan timed out.'))
        self.assertWorkspaceGone(scan)

    def test_min_severity_filtering_is_counted(self):
        for level, minimum, saved, filtered in (('basic', 'medium', 4, 2), ('advanced', 'info', 6, 0)):
            self.make_rule(level=level, min_severity=minimum)
            entry = self.run_new_scan(level).tool_runs['tools']['semgrep']
            self.assertEqual((entry['saved'], entry['filtered_by_min_severity']), (saved, filtered))
        ScanRule.objects.filter(level='basic').update(min_severity='high')
        scan = self.run_new_scan('basic')
        entry = scan.tool_runs['tools']['semgrep']
        self.assertEqual((entry['saved'], entry['filtered_by_min_severity']), (2, 4))
        self.assertEqual(set(Finding.objects.filter(scan=scan).values_list('severity', flat=True)), {'high'})

    def test_unknown_min_severity_keeps_everything(self):
        self.make_rule(min_severity='bogus')
        scan = self.run_new_scan()
        entry = scan.tool_runs['tools']['semgrep']
        self.assertEqual((entry['saved'], entry['filtered_by_min_severity']), (6, 0))

    def test_cleanup_failure_does_not_hide_the_real_error(self):
        make_zip(Path(settings.MEDIA_ROOT) / 'projects' / 'demo.zip', {'../evil.py': b'x'})
        self.make_rule()
        with patch('main_app.tasks.cleanup_workspace', side_effect=OSError('disk')), \
                self.assertLogs('main_app.tasks', 'ERROR'):
            scan = self.run_new_scan()
        self.assertEqual(scan.status, 'failed')
        self.assertIn('SD-ZIP-PATH', scan.error)


EXIT_FAILED = ToolRunResult(ok=False, error_code='SD-TOOL-EXIT', error_message=(
    'Scan failed (SD-TOOL-EXIT). The scan tool stopped with an error (exit code 2).'))
TIMED_OUT = ToolRunResult(ok=False, error_code='SD-TOOL-TIMEOUT', error_message=(
    'Scan failed (SD-TOOL-TIMEOUT). The scan took longer than 60 seconds and was stopped.'))


class ScanFailureTests(ScanEnvMixin, TestCase):
    """Semgrep runs the fake runner unless outcomes names it; other tools get the given outcome."""

    def setUp(self):
        self.setup_env()

    def scan_with(self, outcomes, scan=None):
        for tool in {'semgrep', *outcomes}:
            self.make_rule(tool=tool)

        def fake_run(rule, workdir):
            outcome = outcomes.get(rule.tool)
            if outcome is None:
                return tool_runner.run_tool(rule, workdir)
            if isinstance(outcome, BaseException):
                raise outcome
            return outcome

        stubs = {tool: (lambda path: ([], [])) for tool in outcomes if tool != 'semgrep'}
        with patch('main_app.tasks.run_tool', side_effect=fake_run), patch.dict(tasks.PARSERS, stubs):
            if scan is None:
                return self.run_new_scan()
            run_scan.run(scan.pk)
        scan.refresh_from_db()
        return scan

    def test_one_tool_failing_gives_partial_and_keeps_the_other_findings(self):
        scan = self.scan_with({'trivy': EXIT_FAILED})
        self.assertEqual((scan.status, scan.error), ('partial', 'Partial scan: trivy failed (SD-TOOL-EXIT).'))
        self.assertEqual(Finding.objects.filter(scan=scan, tool='semgrep').count(), 4)
        entry = scan.tool_runs['tools']['trivy']
        self.assertEqual((entry['status'], entry['error_code'], entry['message']),
                         ('failed', 'SD-TOOL-EXIT', 'The scan tool stopped with an error (exit code 2).'))
        self.assertEqual(scan.tool_runs['tools']['semgrep']['status'], 'completed')
        self.assertWorkspaceGone(scan)

    def test_every_attempted_tool_failing_fails_the_scan(self):
        self.make_rule(tool='nuclei')   # no parser: skipped, so not attempted
        scan = self.scan_with({'semgrep': EXIT_FAILED, 'trivy': TIMED_OUT})
        self.assertEqual(scan.status, 'failed')
        self.assertEqual(scan.error, EXIT_FAILED.error_message + ' Also: trivy timed out (SD-TOOL-TIMEOUT).')
        tools = scan.tool_runs['tools']
        self.assertEqual([tools[t]['status'] for t in ('nuclei', 'semgrep', 'trivy')],
                         ['skipped', 'failed', 'timed_out'])
        self.assertEqual(Finding.objects.filter(scan=scan).count(), 0)
        self.assertWorkspaceGone(scan)

    def test_runner_timeout_is_timed_out_and_the_scan_partial(self):
        scan = self.scan_with({'trivy': TIMED_OUT})
        self.assertEqual((scan.status, scan.error),
                         ('partial', 'Partial scan: trivy timed out (SD-TOOL-TIMEOUT).'))
        self.assertEqual(scan.tool_runs['tools']['trivy']['status'], 'timed_out')

    def test_time_limit_after_a_finished_tool_gives_partial_and_skips_the_rest(self):
        scan = self.scan_with({'trivy': SoftTimeLimitExceeded(), 'trufflehog': EXIT_FAILED})
        self.assertEqual((scan.status, scan.error),
                         ('partial', 'Partial scan: trivy timed out (SD-TOOL-TIMEOUT).'))
        tools = scan.tool_runs['tools']
        self.assertEqual(tools['semgrep']['status'], 'completed')
        self.assertEqual((tools['trivy']['status'], tools['trivy']['message']),
                         ('timed_out', tasks.TIME_LIMIT_MESSAGE))
        self.assertEqual((tools['trufflehog']['status'], tools['trufflehog']['reason']),
                         ('skipped', 'scan time limit'))
        self.assertEqual(Finding.objects.filter(scan=scan).count(), 4)
        self.assertTrue(Report.objects.filter(scan=scan).exists())
        self.assertWorkspaceGone(scan)

    def test_time_limit_before_any_finished_tool_fails(self):
        scan = self.scan_with({'clamav': SoftTimeLimitExceeded()})   # clamav runs before semgrep
        self.assertEqual((scan.status, scan.error), ('failed', 'Scan timed out.'))
        tools = scan.tool_runs['tools']
        self.assertEqual(tools['clamav']['status'], 'timed_out')
        self.assertEqual((tools['semgrep']['status'], tools['semgrep']['reason']), ('skipped', 'scan time limit'))
        self.assertEqual(Finding.objects.filter(scan=scan).count(), 0)
        self.assertWorkspaceGone(scan)

    def test_partial_scan_gets_the_report_and_the_ai_summary(self):
        with patch('main_app.tasks.generate_scan_summary.delay') as delay, \
                self.captureOnCommitCallbacks(execute=True):
            scan = self.scan_with({'trivy': EXIT_FAILED})
        self.assertEqual(scan.status, 'partial')
        self.assertTrue(Report.objects.filter(scan=scan).exists())
        delay.assert_called_once_with(scan.pk)

    def test_rerun_of_a_running_scan_starts_clean(self):
        scan = Scan.objects.create(project=self.project, level='basic', status='running')
        for tool in ('semgrep', 'trivy'):
            Finding.objects.create(scan=scan, tool=tool, title='old', severity='high')
        with patch('main_app.tasks.cleanup_workspace', wraps=cleanup_workspace) as cleanup:
            scan = self.scan_with({'trivy': EXIT_FAILED}, scan=scan)
        self.assertEqual(cleanup.call_count, 2)   # at the start of the re-run and at the end
        self.assertEqual(scan.status, 'partial')
        self.assertFalse(Finding.objects.filter(scan=scan, title='old').exists())
        self.assertEqual(Finding.objects.filter(scan=scan, tool='semgrep').count(), 4)
        self.assertWorkspaceGone(scan)

    def test_a_queued_scan_is_not_cleaned_twice(self):
        with patch('main_app.tasks.cleanup_workspace', wraps=cleanup_workspace) as cleanup:
            self.scan_with({})
        self.assertEqual(cleanup.call_count, 1)

    def test_completed_scan_gets_a_score(self):
        scan = self.scan_with({})
        self.assertEqual((scan.status, scan.score), ('completed', 89))   # 2 high, 2 medium

    def test_partial_scan_gets_a_score(self):
        scan = self.scan_with({'trivy': EXIT_FAILED})
        self.assertEqual((scan.status, scan.score), ('partial', 89))

    def test_failed_scan_has_no_score(self):
        scan = self.scan_with({'semgrep': EXIT_FAILED})
        self.assertEqual(scan.status, 'failed')
        self.assertIsNone(scan.score)

    def test_errors_and_messages_hold_no_paths_or_user_code(self):
        def bad_parser(path):
            raise ToolError('SD-TOOL-OUTPUT-JSON', 'The tool result is not valid JSON.')
        with patch.dict(tasks.PARSERS, {'semgrep': bad_parser}):
            scan = self.scan_with({'trivy': EXIT_FAILED, 'trufflehog': TIMED_OUT})
        self.assertEqual(scan.status, 'failed')
        texts = [scan.error] + [e.get('message', '') for e in scan.tool_runs['tools'].values()]
        for text in texts:
            for secret in (settings.SCAN_WORKSPACE, settings.MEDIA_ROOT, 'print(1)', 'demo.zip'):
                self.assertNotIn(secret, text)


class ScoringTests(SimpleTestCase):
    def test_clean_scan_scores_100(self):
        self.assertEqual(compute_score({}), 100)
        self.assertEqual(compute_score({'info': 50, 'weird': 9}), 100)   # not counted

    def test_example_scores(self):
        for counts, expected in (
                ({'high': 2, 'medium': 2}, 89),                                  # Semgrep fixture
                ({'critical': 4, 'high': 3, 'medium': 5, 'low': 1, 'info': 1}, 56),   # Trivy fixture
                ({'high': 7}, 81),                                               # TruffleHog (assumed high)
                ({'critical': 2}, 82),                                           # ClamAV EICAR (assumed critical)
                ({'critical': 32, 'high': 76, 'medium': 46, 'low': 3}, 24)):     # Juice-Shop-like
            with self.subTest(counts=counts):
                self.assertEqual(compute_score(counts), expected)

    def test_any_counted_finding_scores_below_100_and_worse_severities_cost_more(self):
        scores = [compute_score({s: 1}) for s in ('critical', 'high', 'medium', 'low')]
        self.assertEqual(scores, sorted(scores))
        self.assertEqual(len(set(scores)), 4)
        self.assertLess(scores[-1], 100)

    def test_more_findings_never_raise_the_score(self):
        for severity in ('critical', 'high', 'medium', 'low'):
            scores = [compute_score({severity: n, 'high': 3}) for n in range(0, 300)]
            self.assertEqual(scores, sorted(scores, reverse=True), severity)

    def test_always_an_int_between_0_and_100(self):
        for n in (0, 1, 7, 100, 10 ** 6):
            score = compute_score({s: n for s in ('critical', 'high', 'medium', 'low')})
            self.assertIsInstance(score, int)
            self.assertTrue(0 <= score <= 100)
        self.assertEqual(compute_score({s: 10 ** 6 for s in ('critical', 'high', 'medium', 'low')}), 20)


class WorkerStartCleanupTests(SimpleTestCase):
    def test_removes_every_tool_container_and_logs_the_count(self):
        old = [FakeLeftover(), FakeLeftover()]
        fake = FakeDocker(leftovers=old)
        with override_settings(SCAN_RUNNER='docker'), \
                patch('main_app.tool_runner.docker.from_env', return_value=fake), \
                self.assertLogs('main_app.tasks', 'INFO') as logs:
            worker_ready.send(sender=None)   # proves the handler is connected
        self.assertTrue(all(c.removed for c in old))
        self.assertEqual(fake.list_filters, {'label': 'securedeploy=tool-run'})
        self.assertIn('removed 2 old tool containers', logs.output[0])

    def test_docker_down_does_not_stop_the_worker(self):
        with override_settings(SCAN_RUNNER='docker'), \
                patch('main_app.tool_runner.docker.from_env',
                      side_effect=DockerException('down /var/run/docker.sock')), \
                self.assertLogs('main_app.tasks', 'WARNING') as logs:
            tasks.remove_stale_tool_containers(sender=None)
        self.assertNotIn('docker.sock', logs.output[0])

    def test_skipped_with_the_fake_runner(self):
        with override_settings(SCAN_RUNNER='fake'), \
                patch('main_app.tool_runner.docker.from_env', side_effect=AssertionError('docker used')) as env:
            tasks.remove_stale_tool_containers(sender=None)
        env.assert_not_called()


GOOD_PROBE = ("Uid:\t1000\t1000\t1000\t1000\nCapEff:\t0000000000000000\nNoNewPrivs:\t1\nif     lo\n"
              "write /src/target denied\nwrite / denied\nwrite /tmp ok\nwrite /out ok\n")
BAD_PROBE = GOOD_PROBE.replace("Uid:\t1000\t1000\t1000\t1000", "Uid:\t0\t0\t0\t0") + "if   eth0\n"


class SandboxCheckTests(SimpleTestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name).resolve()
        self.workspace = base / 'ws'
        rules = base / 'p-default.yml'
        rules.write_text('rules: []')
        (base / 'trivy' / 'db').mkdir(parents=True)
        (base / 'trivy' / 'db' / 'trivy.db').write_text('x')
        (base / 'clamav').mkdir()
        (base / 'clamav' / 'main.cvd').write_text('x')
        user = f'{os.getuid()}:{os.getgid()}' if hasattr(os, 'getuid') else '1000:1000'
        override = override_settings(SCAN_RUNNER='docker', SCAN_WORKSPACE=str(self.workspace),
                                     SEMGREP_RULES_PATH=str(rules), TRIVY_CACHE_PATH=str(base / 'trivy'),
                                     CLAMAV_DB_PATH=str(base / 'clamav'), TOOL_RUN_USER=user)
        override.enable()
        self.addCleanup(override.disable)

    def check(self, fake, fails=False):
        out = io.StringIO()
        with patch('main_app.tool_runner.docker.from_env', return_value=fake):
            if fails:
                with self.assertRaises(CommandError):
                    call_command('sandbox_check', stdout=out)
            else:
                call_command('sandbox_check', stdout=out)
        return out.getvalue().splitlines()

    def test_good_probe_passes_every_tool_with_the_runner_options(self):
        fake = FakeDocker(output=GOOD_PROBE, output_name='probe.txt')
        rows = self.check(fake)
        self.assertEqual([r.split()[0] for r in rows[1:]], list(tool_runner.TOOLS))
        self.assertTrue(all(r.endswith('PASS') for r in rows[1:]))
        kw = fake.created   # the last tool: clamav
        runner = tool_runner._sandbox_kwargs(tool_runner.TOOLS['clamav'], {}, Path('c'), Path('o'), '1')
        self.assertEqual(set(kw), set(runner))
        self.assertEqual((kw['entrypoint'], kw['command']), (['sh', '-c'], [sandbox_check.PROBE_SCRIPT]))
        self.assertEqual((kw['network_mode'], kw['read_only'], kw['cap_drop'], kw['security_opt']),
                         ('none', True, ['ALL'], ['no-new-privileges']))
        self.assertEqual(kw['labels']['securedeploy'], 'tool-run')
        self.assertEqual({v['bind']: v['mode'] for v in kw['volumes'].values()},
                         {'/src/target': 'ro', '/clamav-db': 'ro', '/out': 'rw'})
        self.assertTrue(fake.container.removed)
        self.assertEqual(list(self.workspace.iterdir()), [])   # temp folders removed

    def test_bad_probe_fails(self):
        rows = self.check(FakeDocker(output=BAD_PROBE, output_name='probe.txt'), fails=True)
        self.assertTrue(all(r.endswith('FAIL') for r in rows[1:]))
        checks = sandbox_check.parse_probe(BAD_PROBE)
        self.assertFalse(checks['non-root'])
        self.assertFalse(checks['no network'])
        self.assertTrue(all(checks[c] for c in ('no caps', 'no-new-privs', 'code ro', 'root ro', 'tmp/out rw')))
        self.assertTrue(all(sandbox_check.parse_probe(GOOD_PROBE).values()))
        self.assertFalse(any(sandbox_check.parse_probe('').values()))

    def test_missing_image_is_reported_and_nothing_is_pulled(self):
        fake = FakeDocker(create_error=ImageNotFound('missing'))
        fake.images = MagicMock()
        rows = self.check(fake, fails=True)
        self.assertTrue(all(r.endswith('FAIL (image not installed)') for r in rows[1:]))
        fake.images.pull.assert_not_called()
        self.assertEqual(list(self.workspace.iterdir()), [])

    def test_missing_tool_data_or_probe_output_fails(self):
        with override_settings(CLAMAV_DB_PATH=str(self.workspace / 'nope')):
            rows = self.check(FakeDocker(output=None, output_name='probe.txt'), fails=True)
        self.assertTrue(rows[1].endswith('FAIL (SD-TOOL-OUTPUT-MISSING)'))
        self.assertTrue(rows[-1].endswith('FAIL (SD-TOOL-DATA)'))

    def test_skipped_unless_the_docker_runner_is_used(self):
        out = io.StringIO()
        with override_settings(SCAN_RUNNER='fake'), \
                patch('main_app.tool_runner.docker.from_env', side_effect=AssertionError('docker used')):
            call_command('sandbox_check', stdout=out)
        self.assertIn('Skipped', out.getvalue())


class SeedScanRulesTests(TestCase):
    def seed(self):
        call_command('seed_scan_rules', stdout=io.StringIO())

    def enabled(self, level):
        return set(ScanRule.objects.filter(level=level, enabled=True).values_list('tool', flat=True))

    def test_creates_the_rules_and_is_idempotent(self):
        self.seed()
        self.seed()
        self.assertEqual(ScanRule.objects.count(), 6)
        basic = ScanRule.objects.get(tool='semgrep', level='basic')
        advanced = ScanRule.objects.get(tool='semgrep', level='advanced')
        self.assertEqual((basic.enabled, basic.min_severity), (True, 'medium'))
        self.assertEqual((advanced.enabled, advanced.min_severity), (True, 'info'))
        self.assertEqual(set(ScanRule.objects.filter(enabled=True).values_list('tool', flat=True)),
                         {'semgrep', 'trufflehog', 'trivy', 'clamav'})

    def test_levels_enable_the_right_tools(self):
        self.seed()
        self.assertEqual(self.enabled('basic'), {'semgrep', 'trufflehog'})
        self.assertEqual(self.enabled('advanced'), {'semgrep', 'trufflehog', 'trivy', 'clamav'})

    def test_timeouts_fit_the_celery_budget(self):
        self.seed()
        timeouts = dict(ScanRule.objects.filter(level='advanced').values_list('tool', 'timeout_seconds'))
        self.assertEqual(timeouts, {'semgrep': 200, 'trufflehog': 60, 'trivy': 90, 'clamav': 120})
        self.assertEqual(ScanRule.objects.get(tool='semgrep', level='basic').timeout_seconds, 200)
        self.assertEqual(ScanRule.objects.get(tool='trufflehog', level='basic').timeout_seconds, 60)
        for level in ('basic', 'advanced'):
            total = sum(ScanRule.objects.filter(level=level, enabled=True).values_list('timeout_seconds', flat=True))
            self.assertLess(total, settings.CELERY_TASK_SOFT_TIME_LIMIT, level)

    def test_reseeding_updates_existing_rows(self):
        ScanRule.objects.create(tool='trivy', level='advanced', enabled=False, timeout_seconds=180,
                                min_severity='info')
        self.seed()
        trivy = ScanRule.objects.get(tool='trivy', level='advanced')
        self.assertEqual((trivy.enabled, trivy.timeout_seconds), (True, 90))


class ScanLevelsTests(APITestCase):
    def setUp(self):
        self.user = User.objects.create_user('levels-user', password=PW)
        for tool, level, enabled in [('semgrep', 'basic', True), ('trufflehog', 'basic', True),
                                     ('semgrep', 'advanced', True), ('trivy', 'advanced', False)]:
            ScanRule.objects.create(tool=tool, level=level, enabled=enabled, timeout_seconds=60,
                                    min_severity='info', config={'secret': 'x'})

    def test_signed_in_user_gets_enabled_tools_per_level(self):
        self.client.force_authenticate(self.user)
        res = self.client.get('/api/scan-levels/')
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json(), {'basic': ['semgrep', 'trufflehog'], 'advanced': ['semgrep']})

    def test_anonymous_gets_401(self):
        self.assertEqual(self.client.get('/api/scan-levels/').status_code, 401)

    def test_disabled_rules_are_not_listed(self):
        self.client.force_authenticate(self.user)
        self.assertNotIn('trivy', self.client.get('/api/scan-levels/').json()['advanced'])

    def test_no_admin_fields_are_leaked(self):
        self.client.force_authenticate(self.user)
        res = self.client.get('/api/scan-levels/')
        self.assertEqual(set(res.json()), {'basic', 'advanced'})
        for tools in res.json().values():
            self.assertTrue(all(isinstance(tool, str) for tool in tools))
        for field in ('timeout_seconds', 'config', 'min_severity', 'enabled', 'secret'):
            self.assertNotIn(field, res.content.decode())


class ScanRuleAdminTests(APITestCase):
    URL = '/api/scan-rules/'

    def setUp(self):
        self.admin = User.objects.create_user('rules-admin', password=PW, is_staff=True)
        self.user = User.objects.create_user('rules-user', password=PW)
        self.semgrep = ScanRule.objects.create(tool='semgrep', level='advanced', enabled=True,
                                               timeout_seconds=300, min_severity='info',
                                               config={'keep': 'me'})
        self.client.force_authenticate(self.admin)

    def new(self, **over):
        data = {'tool': 'trivy', 'level': 'advanced', 'enabled': True, 'timeout_seconds': 90,
                'min_severity': 'info'}
        data.update(over)
        return self.client.post(self.URL, data, format='json')

    def put(self, rule, **over):
        data = {'enabled': rule.enabled, 'timeout_seconds': rule.timeout_seconds,
                'min_severity': rule.min_severity}
        data.update(over)
        return self.client.put(f'{self.URL}{rule.pk}/', data, format='json')

    def test_signed_out_gets_401(self):
        self.client.force_authenticate(None)
        self.assertEqual(self.client.get(self.URL).status_code, 401)

    def test_normal_user_gets_403(self):
        self.client.force_authenticate(self.user)
        self.assertEqual(self.client.get(self.URL).status_code, 403)
        self.assertEqual(self.new().status_code, 403)

    def test_create_and_toggle_keep_config(self):
        res = self.new()
        self.assertEqual(res.status_code, 201)
        self.assertEqual((res.data['tool'], res.data['enabled']), ('trivy', True))
        res = self.put(self.semgrep, enabled=False)
        self.assertEqual(res.status_code, 200)
        self.semgrep.refresh_from_db()
        self.assertEqual((self.semgrep.enabled, self.semgrep.config), (False, {'keep': 'me'}))

    def test_unknown_tool_is_a_field_error(self):
        res = self.new(tool='bandit')
        self.assertEqual(res.status_code, 400)
        self.assertIn('Unknown tool', str(res.data['tool']))

    def test_duplicate_tool_and_level_is_a_field_error(self):
        res = self.new(tool='semgrep')
        self.assertEqual(res.status_code, 400)
        self.assertEqual(res.data['tool'], ['A rule for this tool and level already exists.'])
        self.assertNotIn('non_field_errors', res.data)
        self.assertEqual(self.new(tool='semgrep', level='basic').status_code, 201)

    def test_over_budget_create_is_refused(self):
        res = self.new(timeout_seconds=300)
        self.assertEqual(res.status_code, 400)
        message = str(res.data['non_field_errors'])
        self.assertIn('600 s', message)
        self.assertIn('570 s', message)
        self.assertFalse(ScanRule.objects.filter(tool='trivy').exists())

    def test_over_budget_update_is_refused(self):
        trivy = ScanRule.objects.create(tool='trivy', level='advanced', enabled=False,
                                        timeout_seconds=300, min_severity='info')
        self.assertEqual(self.put(trivy, enabled=True).status_code, 400)
        self.assertEqual(self.put(self.semgrep, timeout_seconds=571).status_code, 400)
        self.assertEqual(self.put(self.semgrep, timeout_seconds=570).status_code, 200)
        trivy.refresh_from_db()
        self.assertFalse(trivy.enabled)

    def test_disabled_rules_are_not_counted(self):
        ScanRule.objects.create(tool='clamav', level='advanced', enabled=False,
                                timeout_seconds=900, min_severity='info')
        self.assertEqual(self.new(timeout_seconds=270).status_code, 201)
        self.assertEqual(self.new(tool='trufflehog', enabled=False, timeout_seconds=900).status_code, 201)

    def test_timeout_above_900_is_refused(self):
        res = self.put(self.semgrep, timeout_seconds=950)
        self.assertEqual(res.status_code, 400)
        self.assertIn('timeout_seconds', res.data)


class PdfMarkdownTests(TestCase):
    SAMPLE = (
        "### Overview\n\n"
        "The scan found **2 issues** in `app.py`.\n\n"
        "* **High:** hardcoded secret\n"
        "    * nested point\n"
        "        * deeper point\n"
        "- dash bullet\n"
        "1. first step\n"
        "2. second step\n\n"
        "---\n"
        "#### Next steps\n"
    )

    def setUp(self):
        from reportlab.lib.styles import getSampleStyleSheet
        self.styles = getSampleStyleSheet()
        owner = User.objects.create_user("pdf-md-owner")
        project = Project.objects.create(owner=owner, name="PDF markdown", description="")
        self.scan = Scan.objects.create(project=project)

    def texts(self, text):
        from .reports import markdown_to_flowables
        flowables = markdown_to_flowables(text, self.styles)
        return [f.getPlainText() for f in flowables if hasattr(f, "getPlainText")]

    def build(self, summary, explanation=""):
        from .reports import build_report_pdf
        self.scan.ai_summary = summary
        self.scan.save()
        Finding.objects.create(
            scan=self.scan, tool="sample", title="Example", severity="high",
            description="d", ai_explanation=explanation,
        )
        return build_report_pdf(self.scan).read()

    def test_sample_has_no_markdown_marks(self):
        texts = self.texts(self.SAMPLE)
        joined = "\n".join(texts)
        self.assertNotIn("###", joined)
        self.assertNotIn("**", joined)
        self.assertFalse(any(t.startswith("* ") for t in texts))
        self.assertIn("2 issues", joined)
        self.assertIn("app.py", joined)

    def test_sample_builds_pdf(self):
        self.assertTrue(self.build(self.SAMPLE, self.SAMPLE).startswith(b"%PDF-"))

    def test_hostile_input_does_not_crash(self):
        cases = [
            "<b>x</b>", "<script>alert(1)</script>", "<para>", "<img src=x>",
            "<font color=red>x</font>", "unbalanced ** bold", "a" * 5000,
            "a" * 5000 + " " + "b" * 5000, " " * 500 + "* deep bullet",
            "# <b>head", "1. <img src=x>", "", "   \n  \n", "`", "**",
        ]
        for case in cases:
            with self.subTest(case=case[:30]):
                self.texts(case)
                self.assertTrue(self.build(case, case).startswith(b"%PDF-"))
                self.scan.findings.all().delete()

    def test_tags_stay_literal_text(self):
        for tag in ("<b>x</b>", "<para>", "<img src=x>"):
            with self.subTest(tag=tag):
                self.assertIn(tag, "\n".join(self.texts(tag)))

    def test_unbalanced_bold_stays_literal(self):
        self.assertEqual(self.texts("a ** b"), ["a ** b"])

    def test_long_word_and_deep_indent(self):
        self.assertEqual(self.texts("a" * 5000), ["a" * 5000])
        self.assertEqual(self.texts(" " * 500 + "* item"), ["item"])

    def test_fallback_for_every_paragraph_type(self):
        text = "# Head\n* bullet\n1. numbered\nplain"
        with patch("main_app.reports.inline", return_value="<b>broken"):
            texts = self.texts(text)
        self.assertEqual(texts, ["Head", "bullet", "numbered", "plain"])

    def test_no_ai_explanation_section_when_empty(self):
        from .reports import Paragraph
        with patch("main_app.reports.Paragraph", wraps=Paragraph) as paragraph:
            self.build("Summary", "")
        self.assertNotIn("AI explanation", [c.args[0] for c in paragraph.call_args_list])


class ReportPdfTests(TestCase):
    TOOL_RUNS = {"tools": {
        "semgrep": {"status": "completed", "incomplete": True},
        "trivy": {"status": "failed", "error_code": "SD-TOOL-EXIT",
                  "message": "The scan tool stopped with an error (exit code 2)."},
        "clamav": {"status": "skipped", "reason": "no parser yet"},
        "trufflehog": {"status": "completed"},
    }}

    def setUp(self):
        owner = User.objects.create_user("pdf-owner")
        project = Project.objects.create(owner=owner, name="PDF report", description="")
        self.scan = Scan.objects.create(project=project, status="completed", score=80,
                                        finished_at=timezone.now())

    def add(self, severity, file="a.py", title="Example", **extra):
        return Finding.objects.create(scan=self.scan, tool="semgrep", rule_id=f"rule.{severity}",
                                      title=title, severity=severity, file=file, **extra)

    def build(self):
        from . import reports
        with patch("main_app.reports.Paragraph", wraps=reports.Paragraph) as paragraph, \
             patch("main_app.reports.Table", wraps=reports.Table) as table:
            pdf = reports.build_report_pdf(self.scan).read()
        self.assertTrue(pdf.startswith(b"%PDF-"))
        texts = [c.args[0] for c in paragraph.call_args_list]
        return texts, table.call_args_list

    def test_completed_scan_with_findings_builds(self):
        self.add("high")
        texts, _ = self.build()
        self.assertIn("All tools completed.", texts)
        self.assertTrue(any(t.startswith("Date: ") and "Status: completed" in t for t in texts))

    def test_no_findings_builds(self):
        texts, tables = self.build()
        self.assertIn("No findings recorded.", texts)
        self.assertEqual(tables[0].args[0][1], [0, 0, 0, 0, 0, 0])

    def test_partial_scan_shows_error_line_and_appendix(self):
        self.scan.status = "partial"
        self.scan.error = "Partial scan: trivy failed (SD-TOOL-EXIT)."
        self.scan.tool_runs = self.TOOL_RUNS
        self.scan.save()
        texts, _ = self.build()
        self.assertIn("Partial scan: trivy failed (SD-TOOL-EXIT).", texts)
        self.assertIn("The scan tool stopped with an error (exit code 2). (SD-TOOL-EXIT)", texts)
        self.assertIn("no parser yet", texts)
        self.assertNotIn("All tools completed.", texts)

    def test_completed_scan_has_no_error_line(self):
        self.scan.error = "should not show"
        self.scan.save()
        texts, _ = self.build()
        self.assertNotIn("should not show", texts)

    def test_tool_issues(self):
        from .reports import tool_issues
        self.scan.tool_runs = self.TOOL_RUNS
        self.assertEqual(tool_issues(self.scan), [
            ("semgrep", "Incomplete", "Results incomplete (output limit reached)."),
            ("trivy", "Failed", "The scan tool stopped with an error (exit code 2). (SD-TOOL-EXIT)"),
            ("clamav", "Skipped", "no parser yet"),
        ])
        self.scan.tool_runs = {}
        self.assertEqual(tool_issues(self.scan), [])

    def test_summary_counts_and_total_counts_every_finding(self):
        for severity in ("critical", "high", "high", "low", "info", "unknown"):
            self.add(severity)
        _, tables = self.build()
        self.assertEqual(tables[0].args[0], [
            ["Critical", "High", "Medium", "Low", "Info", "Total"],
            [1, 2, 0, 1, 1, 6],
        ])

    def test_findings_table_has_one_row_per_finding_sorted_by_severity_then_file(self):
        from .reports import sorted_findings
        self.add("low", "a.py")
        self.add("critical", "z.py")
        self.add("critical", "b.py")
        self.add("info", "a.py")
        self.add("medium", "a.py")
        self.assertEqual([(f.severity, f.file) for f in sorted_findings(self.scan)], [
            ("critical", "b.py"), ("critical", "z.py"), ("medium", "a.py"), ("low", "a.py"), ("info", "a.py")])
        _, tables = self.build()
        findings_table = tables[1]
        self.assertEqual(len(findings_table.args[0]), 6)
        self.assertEqual(findings_table.kwargs["repeatRows"], 1)

    def test_ai_explanations_only_for_findings_that_have_one(self):
        self.add("high")
        texts, _ = self.build()
        self.assertNotIn("AI explanations", texts)
        explained = self.add("low", ai_explanation="Fix it like this.")
        texts, _ = self.build()
        self.assertIn("AI explanations", texts)
        self.assertIn(f"Finding #{explained.pk} - rule.low", texts)

    def test_finding_details_one_entry_per_rule(self):
        self.add("high", "a.py", description="Explains the high issue.")
        self.add("high", "c.py", description="Second copy, not shown.")
        Finding.objects.create(scan=self.scan, tool="trivy", rule_id=None, title="No rule id",
                               severity="critical", description="Uses the title.")
        texts, _ = self.build()
        start = texts.index("Finding details")
        headings = [t for t in texts[start:] if " · " in t]
        self.assertEqual(headings, ["CRITICAL · trivy · No rule id", "HIGH · semgrep · rule.high"])
        self.assertIn("Explains the high issue.", texts)
        self.assertNotIn("Second copy, not shown.", texts)
        self.assertIn("Found in 2 places", texts)
        self.assertIn("Found in 1 place", texts)

    def test_finding_details_only_critical_and_high_then_the_note(self):
        from .reports import DETAILS_NOTE
        for severity in ("critical", "high", "medium", "low", "info"):
            self.add(severity, description=f"{severity} description")
        texts, _ = self.build()
        start = texts.index("Finding details")
        headings = [t for t in texts[start:] if " · " in t]
        self.assertEqual(headings, ["CRITICAL · semgrep · rule.critical", "HIGH · semgrep · rule.high"])
        for severity in ("medium", "low", "info"):
            self.assertNotIn(f"{severity} description", texts)
        last_entry = max(i for i, t in enumerate(texts) if t.startswith("Found in "))
        self.assertEqual(texts[last_entry + 1], DETAILS_NOTE)
        self.assertTrue(DETAILS_NOTE.startswith("Medium, low and info findings are listed in the table above"))

    def test_long_descriptions_are_cut_at_300(self):
        self.add("high", description="word " * 400)
        texts, _ = self.build()
        description = next(t for t in texts if t.startswith("word "))
        self.assertTrue(description.endswith("…"))
        self.assertLessEqual(len(description), 301)
        self.assertGreater(len(description), 290)

    def test_markup_in_title_and_path_is_escaped(self):
        self.add("high", file="<b>&</b>/" + "x" * 480, title="<script>&",
                 description="<img src=x> & <para>")
        texts, _ = self.build()
        joined = "\n".join(texts)
        self.assertIn("&lt;b&gt;&amp;&lt;/b&gt;", joined)
        self.assertIn("&lt;script&gt;&amp;", joined)
        self.assertIn("&lt;img src=x&gt; &amp; &lt;para&gt;", joined)
        for raw in ("<b>&</b>", "<script>", "<img", "<para>"):
            self.assertNotIn(raw, joined)


TRIVY_FIXTURE = Path(__file__).resolve().parent / 'fixtures' / 'trivy_sample.json'
FINDING_KEYS = {'tool', 'rule_id', 'title', 'severity', 'cwe', 'cwes', 'cve', 'file', 'line', 'description'}


def trivy_vuln(**over):
    vuln = {'VulnerabilityID': 'CVE-2023-46233', 'PkgName': 'crypto-js', 'InstalledVersion': '3.3.0',
            'FixedVersion': '4.2.0', 'Title': 'crypto-js: weak PBKDF2', 'Description': 'PBKDF2 is weak.',
            'Severity': 'CRITICAL', 'CweIDs': ['CWE-328', 'CWE-916']}
    vuln.update(over)
    return vuln


class TrivyParserTests(SimpleTestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def parse_data(self, data):
        path = Path(self.tmp.name) / 'trivy.json'
        path.write_text(json.dumps(data))
        return parse_trivy(path)

    def parse(self, results):
        return self.parse_data({'Results': results})

    def vulns(self, *vulns):
        return self.parse([{'Target': 'package-lock.json', 'Vulnerabilities': list(vulns)}])

    def test_fixture_gives_eleven_findings(self):
        findings, errors = parse_trivy(TRIVY_FIXTURE)
        self.assertEqual(errors, [])
        self.assertEqual(len(findings), 11)
        self.assertEqual({f['tool'] for f in findings}, {'trivy'})
        for finding in findings:
            self.assertEqual(set(finding), FINDING_KEYS)

    def test_fixture_secrets_are_never_copied(self):
        blob = json.dumps(parse_trivy(TRIVY_FIXTURE))
        for value in ('AKIAFAKEKEYFORTESTS1', 'FAKEKEYMATERIAL'):
            self.assertNotIn(value, blob)

    def test_cve_finding_fields(self):
        findings, errors = self.vulns(trivy_vuln())
        self.assertEqual(errors, [])
        self.assertEqual(findings, [{
            'tool': 'trivy', 'rule_id': 'CVE-2023-46233', 'title': 'crypto-js: weak PBKDF2',
            'severity': 'critical', 'cwe': 'CWE-328', 'cwes': ['CWE-328', 'CWE-916'],
            'cve': 'CVE-2023-46233', 'file': 'package-lock.json', 'line': None,
            'description': 'crypto-js@3.3.0 is affected. Fixed in 4.2.0. PBKDF2 is weak.'}])

    def test_all_five_severity_labels(self):
        labels = {'CRITICAL': 'critical', 'HIGH': 'high', 'MEDIUM': 'medium', 'LOW': 'low', 'UNKNOWN': 'info'}
        findings, _ = self.vulns(*[trivy_vuln(VulnerabilityID=f'CVE-2020-{i}', Severity=label)
                                   for i, label in enumerate(labels)])
        self.assertEqual([f['severity'] for f in findings], list(labels.values()))

    def test_only_cve_and_ghsa_ids_go_into_cve(self):
        findings, _ = self.vulns(trivy_vuln(VulnerabilityID='NSWG-ECO-428'),
                                 trivy_vuln(VulnerabilityID='GHSA-abcd-efgh-ijkl'),
                                 trivy_vuln(VulnerabilityID='CVE-' + '1' * 40))
        self.assertEqual((findings[0]['rule_id'], findings[0]['cve']), ('NSWG-ECO-428', ''))
        self.assertEqual(findings[1]['cve'], 'GHSA-abcd-efgh-ijkl')
        self.assertEqual(len(findings[2]['cve']), 30)

    def test_same_cve_in_two_versions_stays_two_rows(self):
        findings, _ = self.vulns(trivy_vuln(InstalledVersion='0.1.0'), trivy_vuln(InstalledVersion='0.4.0'),
                                 trivy_vuln(InstalledVersion='0.4.0'))
        self.assertEqual(len(findings), 2)

    def test_no_fixed_version(self):
        findings, _ = self.vulns(trivy_vuln(FixedVersion=None))
        self.assertIn('No fix available.', findings[0]['description'])

    def test_only_failed_misconfigs_with_their_line(self):
        def misconfig(rule, status, **over):
            m = {'ID': rule, 'Title': 'latest tag', 'Message': 'Pin the tag', 'Resolution': 'Add a tag',
                 'Severity': 'MEDIUM', 'Status': status, 'CauseMetadata': {'StartLine': 3}}
            m.update(over)
            return m
        findings, errors = self.parse([{'Target': '/src/target/Dockerfile', 'Misconfigurations': [
            misconfig('DS-0001', 'FAIL'), misconfig('DS-0001', 'FAIL'), misconfig('DS-0002', 'PASS'),
            misconfig('DS-0003', 'FAIL', CauseMetadata=None)]}])
        self.assertEqual(errors, [])
        self.assertEqual([(f['rule_id'], f['line']) for f in findings], [('DS-0001', 3), ('DS-0003', None)])
        self.assertEqual(findings[0]['file'], 'Dockerfile')
        self.assertEqual(findings[0]['description'], 'Pin the tag Fix: Add a tag')
        self.assertEqual((findings[0]['cwes'], findings[0]['cve']), ([], ''))

    def test_secret_value_is_never_copied(self):
        secret = {'RuleID': 'aws-access-key-id', 'Title': 'AWS Access Key ID', 'Severity': 'CRITICAL',
                  'StartLine': 1, 'Match': 'AKIAREALLOOKINGKEY12',
                  'Code': {'Lines': [{'Content': 'KEY = "AKIAREALLOOKINGKEY12"'}]}}
        findings, errors = self.parse([{'Target': 'config.py', 'Secrets': [secret, secret]}])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]['rule_id'], 'secret.aws-access-key-id')
        self.assertEqual(findings[0]['title'], 'Exposed secret: AWS Access Key ID')
        self.assertEqual(findings[0]['severity'], 'critical')
        self.assertEqual(findings[0]['cwes'], ['CWE-798'])
        self.assertNotIn('AKIAREALLOOKINGKEY12', json.dumps([findings, errors]))

    def test_empty_output(self):
        for data in ({}, {'Results': []}, {'Results': None}, {'Results': [{'Target': 'terraform'}]}):
            self.assertEqual(self.parse_data(data), ([], []))


class TrivyParserHostileTests(SimpleTestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def parse(self, results):
        path = Path(self.tmp.name) / 'trivy.json'
        path.write_text(json.dumps({'Results': results}))
        return parse_trivy(path)

    def test_malformed_items_add_errors_and_parsing_goes_on(self):
        findings, errors = self.parse([{'Target': 'package-lock.json', 'Vulnerabilities': [
            'not an object', {'Severity': 'HIGH'}, trivy_vuln()]}])
        self.assertEqual(len(findings), 1)
        self.assertEqual(errors, [{'type': 'MalformedResult', 'path': 'package-lock.json',
                                   'message': 'The Trivy result could not be parsed.'}] * 2)

    def test_bad_blocks_and_targets_become_errors(self):
        findings, errors = self.parse(['not a block',
                                       {'Target': '../../etc/passwd', 'Vulnerabilities': [trivy_vuln()]},
                                       {'Target': '/etc/passwd', 'Vulnerabilities': [trivy_vuln()]},
                                       {'Target': 'C:/Windows/x', 'Secrets': [{'RuleID': 'x'}]}])
        self.assertEqual(findings, [])
        self.assertEqual([e['type'] for e in errors], ['MalformedResult'] * 4)
        self.assertEqual({e['path'] for e in errors}, {''})

    def test_long_text_and_nul_are_clipped(self):
        vuln = trivy_vuln(VulnerabilityID='CVE-\x00' + 'A' * 400, Title='T\x00' + 'x' * 400,
                          Description='d' * 5000)
        findings, _ = self.parse([{'Target': 'a/' + 'b' * 600, 'Vulnerabilities': [vuln]}])
        f = findings[0]
        self.assertEqual([len(f[k]) for k in ('rule_id', 'title', 'file', 'description', 'cve')],
                         [255, 255, 500, 1000, 30])
        self.assertNotIn('\x00', ''.join(str(value) for value in f.values()))

    def test_odd_field_types_do_not_crash(self):
        findings, errors = self.parse([{
            'Target': 'x.lock',
            'Vulnerabilities': [trivy_vuln(Severity=5, CweIDs='CWE-79', Title=None, PkgName=['x'],
                                           FixedVersion={'a': 1})],
            'Misconfigurations': [{'ID': 'DS-1', 'Status': 'FAIL', 'CauseMetadata': {'StartLine': 99999999999}}],
            'Secrets': [{'RuleID': 'k', 'StartLine': True}]}])
        self.assertEqual(errors, [])
        self.assertEqual([(f['rule_id'], f['severity'], f['line']) for f in findings],
                         [('CVE-2023-46233', 'info', None), ('DS-1', 'info', None), ('secret.k', 'high', None)])
        self.assertEqual(findings[0]['title'], 'CVE-2023-46233')
        self.assertEqual(findings[0]['cwes'], ['CWE-79'])

    def test_too_many_errors_are_capped(self):
        _, errors = self.parse([{'Target': 'a.lock', 'Vulnerabilities': ['bad'] * 250}])
        self.assertEqual(len(errors), 201)
        self.assertEqual(errors[-1]['type'], 'TooManyErrors')

    def test_invalid_json_raises_tool_error(self):
        path = Path(self.tmp.name) / 'trivy.json'
        path.write_text('not json')
        with self.assertRaises(ToolError):
            parse_trivy(path)


TRUFFLEHOG_FIXTURE = Path(__file__).resolve().parent / 'fixtures' / 'trufflehog_sample.jsonl'
TRUFFLEHOG_KEYS = {'tool', 'rule_id', 'title', 'severity', 'cwe', 'cwes', 'cve', 'file', 'line', 'description'}
FAKE_SECRET = 'AKIAFAKEKEY0000TEST1:fakeSecretValue0000000000000000000000000'


def trufflehog_result(**over):
    result = {
        'SourceMetadata': {'Data': {'Filesystem': {'file': '/src/target/app/config.py', 'line': 3}}},
        'DetectorName': 'AWS', 'DetectorDescription': 'AWS keys give access to cloud resources.',
        'Verified': False, 'Raw': 'AKIAFAKEKEY0000TEST1', 'RawV2': FAKE_SECRET,
        'Redacted': 'AKIAFAKEKEY0000TEST1', 'SecretParts': {'key': FAKE_SECRET},
    }
    result.update(over)
    return result


class TruffleHogParserTests(SimpleTestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def parse_text(self, text):
        path = Path(self.tmp.name) / 'trufflehog.jsonl'
        path.write_text(text, encoding='utf-8')
        return parse_trufflehog(path)

    def parse(self, results):
        return self.parse_text(''.join(json.dumps(r) + '\n' for r in results))

    def test_fixture_gives_six_findings(self):
        findings, errors = parse_trufflehog(TRUFFLEHOG_FIXTURE)
        self.assertEqual(errors, [])
        self.assertEqual(len(findings), 6)
        self.assertEqual({f['tool'] for f in findings}, {'trufflehog'})
        for finding in findings:
            self.assertEqual(set(finding), TRUFFLEHOG_KEYS)

    def test_fixture_secret_values_are_never_copied(self):
        raw = [json.loads(line) for line in TRUFFLEHOG_FIXTURE.read_text(encoding='utf-8').splitlines() if line]
        blob = json.dumps(parse_trufflehog(TRUFFLEHOG_FIXTURE))
        for result in raw:
            for field in ('Raw', 'RawV2', 'Redacted'):
                value = result.get(field)
                if value and len(value) > 4:
                    self.assertNotIn(value, blob)
        self.assertNotIn('FAKEKEY', blob)

    def test_finding_fields(self):
        findings, errors = self.parse([trufflehog_result()])
        self.assertEqual(errors, [])
        f = findings[0]
        self.assertEqual((f['rule_id'], f['title']), ('trufflehog.aws', 'Exposed secret: AWS'))
        self.assertEqual((f['severity'], f['cwe'], f['cwes'], f['cve']), ('high', 'CWE-798', ['CWE-798'], ''))
        self.assertEqual((f['file'], f['line']), ('app/config.py', 3))
        self.assertTrue(f['description'].startswith('AWS keys give access to cloud resources. (match: AKIA..., id: '))

    def test_secret_value_appears_nowhere(self):
        findings, errors = self.parse([trufflehog_result()])
        blob = json.dumps([findings, errors])
        for value in (FAKE_SECRET, 'AKIAFAKEKEY0000TEST1', 'fakeSecretValue'):
            self.assertNotIn(value, blob)

    def test_verified_is_critical(self):
        findings, _ = self.parse([trufflehog_result(Verified=True), trufflehog_result(Verified='true', RawV2='x')])
        self.assertEqual([f['severity'] for f in findings], ['critical', 'high'])

    def test_hints(self):
        key = '-----BEGIN RSA PRIVATE KEY-----\nMIIEFAKEKEYMATERIAL\n-----END RSA PRIVATE KEY-----'
        findings, _ = self.parse([
            trufflehog_result(DetectorName='PrivateKey', Raw=key, RawV2='', Redacted=key),
            trufflehog_result(DetectorName='JWT', Raw='eyJhbGciOiJIUzI1NiJ9.e30.sig', RawV2='', Redacted=''),
            trufflehog_result(Raw='', RawV2='', Redacted='')])
        self.assertIn('(match: -----BEGIN RSA PRIVATE KEY-----, id: ', findings[0]['description'])
        self.assertNotIn('MIIE', findings[0]['description'])
        self.assertIn('(match: eyJh..., id: ', findings[1]['description'])
        self.assertTrue(findings[2]['description'].endswith('(match: hidden, id: unknown)'))

    def test_same_secret_same_place_is_one_finding(self):
        findings, _ = self.parse([trufflehog_result(), trufflehog_result(),
                                  trufflehog_result(SourceMetadata={'Data': {'Filesystem': {'file': 'other.py', 'line': 3}}})])
        self.assertEqual([f['file'] for f in findings], ['app/config.py', 'other.py'])
        self.assertEqual(findings[0]['description'][-13:], findings[1]['description'][-13:])

    def test_empty_output(self):
        self.assertEqual(self.parse_text(''), ([], []))
        self.assertEqual(self.parse_text('\n\n'), ([], []))


class TruffleHogParserHostileTests(SimpleTestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def parse_text(self, text):
        path = Path(self.tmp.name) / 'trufflehog.jsonl'
        path.write_text(text, encoding='utf-8')
        return parse_trufflehog(path)

    def parse(self, results):
        return self.parse_text(''.join(json.dumps(r) + '\n' for r in results))

    def test_bad_json_line_is_an_error_and_parsing_goes_on(self):
        text = json.dumps(trufflehog_result()) + '\n' + 'not json ' + FAKE_SECRET + '\n[1, 2]\n'
        findings, errors = self.parse_text(text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(errors, [{'type': 'InvalidLine', 'path': '',
                                   'message': 'A line of the TruffleHog output is not valid JSON.'}] * 2)
        self.assertNotIn('fakeSecretValue', json.dumps(errors))

    def test_malformed_results_add_errors(self):
        findings, errors = self.parse([{'DetectorName': 'AWS'},
                                       trufflehog_result(DetectorName=''),
                                       trufflehog_result(SourceMetadata={'Data': None}),
                                       trufflehog_result()])
        self.assertEqual(len(findings), 1)
        self.assertEqual([e['type'] for e in errors], ['MalformedResult'] * 3)
        self.assertEqual(errors[1]['path'], 'app/config.py')

    def test_paths_outside_the_project_become_errors(self):
        findings, errors = self.parse([
            trufflehog_result(SourceMetadata={'Data': {'Filesystem': {'file': p, 'line': 1}}})
            for p in ('../../etc/passwd', '/etc/passwd', '/src/target/../../etc/passwd', 'C:/x')])
        self.assertEqual(findings, [])
        self.assertEqual({e['path'] for e in errors}, {''})

    def test_odd_types_and_long_text(self):
        findings, errors = self.parse([trufflehog_result(
            DetectorName='A\x00' + 'B' * 400, DetectorDescription=['x'], Raw=5, RawV2=None, Redacted=7,
            SourceMetadata={'Data': {'Filesystem': {'file': 'a/' + 'b' * 600, 'line': True}}})])
        self.assertEqual(errors, [])
        f = findings[0]
        self.assertEqual((len(f['rule_id']), len(f['title']), len(f['file']), f['line']), (255, 255, 500, None))
        self.assertNotIn('\x00', ''.join(str(v) for v in f.values()))
        self.assertEqual(f['description'], '(match: hidden, id: unknown)')

    @override_settings(MAX_TOOL_OUTPUT_LINES=3)
    def test_too_many_lines_is_kept_even_past_the_error_cap(self):
        findings, errors = self.parse([trufflehog_result()] * 5)
        self.assertEqual(len(findings), 1)
        self.assertEqual(errors[0]['type'], 'TooManyLines')

    def test_too_many_errors_are_capped_with_too_many_lines_first(self):
        with override_settings(MAX_TOOL_OUTPUT_LINES=250):
            findings, errors = self.parse_text('bad\n' * 251)
        self.assertEqual(findings, [])
        self.assertEqual(len(errors), 201)
        self.assertEqual((errors[0]['type'], errors[-1]['type']), ('TooManyLines', 'TooManyErrors'))


CLAMAV_FIXTURE = Path(__file__).resolve().parent / 'fixtures' / 'clamav_sample.txt'
CLAMAV_SUMMARY_BLOCK = ('\n----------- SCAN SUMMARY -----------\nKnown viruses: 3628222\n'
                        'Scanned files: 2\nInfected files: 1\n')


class ClamAVParserTests(SimpleTestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def parse_text(self, text):
        path = Path(self.tmp.name) / 'clamav.log'
        path.write_bytes(text.encode('utf-8') if isinstance(text, str) else text)
        return parse_clamav(path)

    def test_fixture_gives_two_findings(self):
        findings, errors = parse_clamav(CLAMAV_FIXTURE)
        self.assertEqual(errors, [])
        self.assertEqual([f['file'] for f in findings], ['eicar.txt', 'sub dir/second file.exe'])

    def test_one_infected_file(self):
        findings, errors = self.parse_text('/src/target/eicar.txt: Eicar-Signature FOUND\n' + CLAMAV_SUMMARY_BLOCK)
        self.assertEqual(errors, [])
        self.assertEqual(findings, [{
            'tool': 'clamav', 'rule_id': 'clamav.Eicar-Signature', 'title': 'Malware detected: Eicar-Signature',
            'severity': 'critical', 'cwe': 'CWE-506', 'cwes': ['CWE-506'], 'cve': '',
            'file': 'eicar.txt', 'line': None,
            'description': 'ClamAV detected a known malware signature in this file.'}])

    def test_no_infected_files(self):
        self.assertEqual(self.parse_text('LibClamAV Warning: old database\n' + CLAMAV_SUMMARY_BLOCK), ([], []))
        self.assertEqual(self.parse_text(''), ([], []))

    def test_several_infected_files_and_duplicates(self):
        findings, _ = self.parse_text('/src/target/a.exe: Win.Trojan.A FOUND\n'
                                      '/src/target/b/c.js: Js.Malware.B FOUND\n'
                                      '/src/target/a.exe: Win.Trojan.A FOUND\n'
                                      '/src/target/a.exe: Win.Other.C FOUND\n')
        self.assertEqual([(f['file'], f['rule_id']) for f in findings],
                         [('a.exe', 'clamav.Win.Trojan.A'), ('b/c.js', 'clamav.Js.Malware.B'),
                          ('a.exe', 'clamav.Win.Other.C')])

    def test_summary_block_is_never_parsed(self):
        findings, errors = self.parse_text(CLAMAV_SUMMARY_BLOCK + '/src/target/x: Late.Sig FOUND\nnonsense\n')
        self.assertEqual((findings, errors), ([], []))


class ClamAVParserHostileTests(SimpleTestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def parse_text(self, text):
        path = Path(self.tmp.name) / 'clamav.log'
        path.write_bytes(text.encode('utf-8') if isinstance(text, str) else text)
        return parse_clamav(path)

    def test_malformed_line_is_an_error_and_parsing_goes_on(self):
        findings, errors = self.parse_text('garbage /src/target/secret.txt line\n'
                                           '/src/target/eicar.txt: Eicar-Signature FOUND\n')
        self.assertEqual(len(findings), 1)
        self.assertEqual(errors, [{'type': 'MalformedLine', 'path': '',
                                   'message': 'A line of the ClamAV output could not be parsed.'}])

    def test_tool_error_lines_have_a_fixed_message(self):
        findings, errors = self.parse_text("/src/target/private.key: Access denied. ERROR\n"
                                           "WARNING: /src/target/x: Can't open file\n")
        self.assertEqual(findings, [])
        self.assertEqual([e['type'] for e in errors], ['ClamAVError'] * 2)
        self.assertNotIn('private.key', json.dumps(errors))

    def test_paths_outside_the_project_become_errors(self):
        findings, errors = self.parse_text('/src/target/../../etc/passwd: Evil.Sig FOUND\n'
                                           '/etc/shadow: Evil.Sig FOUND\n'
                                           '../x: Evil.Sig FOUND\n')
        self.assertEqual(findings, [])
        self.assertEqual([e['type'] for e in errors], ['MalformedLine'] * 3)
        self.assertNotIn('etc', json.dumps(errors))

    def test_tricky_file_names(self):
        findings, errors = self.parse_text('/src/target/evil: Fake FOUND: Real.Sig FOUND\n'
                                           '/src/target/ERROR.txt: Eicar-Signature FOUND\n'
                                           '/src/target/' + 'n' * 700 + ': Long.Sig FOUND\n')
        self.assertEqual(errors, [])
        self.assertEqual([f['rule_id'] for f in findings],
                         ['clamav.Real.Sig', 'clamav.Eicar-Signature', 'clamav.Long.Sig'])
        self.assertEqual(findings[0]['file'], 'evil: Fake FOUND')
        self.assertEqual(len(findings[2]['file']), 500)

    def test_long_signature_and_nul_are_clipped(self):
        findings, _ = self.parse_text(b'/src/target/a\x00b.txt: ' + b'S' * 400 + b' FOUND\n')
        f = findings[0]
        self.assertEqual((f['file'], len(f['rule_id']), len(f['title'])), ('ab.txt', 255, 255))

    @override_settings(MAX_TOOL_OUTPUT_LINE_BYTES=100)
    def test_line_too_long_is_kept_as_its_own_type(self):
        findings, errors = self.parse_text('/src/target/' + 'x' * 200 + ': Sig FOUND\n'
                                           '/src/target/ok.txt: Sig FOUND\n')
        self.assertEqual([f['file'] for f in findings], ['ok.txt'])
        self.assertEqual([e['type'] for e in errors], ['LineTooLong'])

    @override_settings(MAX_TOOL_OUTPUT_LINES=250)
    def test_too_many_lines_survives_the_error_cap(self):
        findings, errors = self.parse_text('bad\n' * 251)
        self.assertEqual(findings, [])
        self.assertEqual(len(errors), 201)
        self.assertEqual((errors[0]['type'], errors[-1]['type']), ('TooManyLines', 'TooManyErrors'))
