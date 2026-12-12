from django.contrib.auth import get_user_model
from rest_framework.test import APITestCase, APITransactionTestCase
from tempfile import TemporaryDirectory
from unittest.mock import patch

User = get_user_model()

from django.contrib.auth import get_user_model
from django.test import override_settings

from .models import Finding, Project, Report, Scan
from .tasks import run_scan
from .ai import AIServiceError, generate_reply
from .scan_ai import finding_context, redact_secrets, summarize_scan
from django.core.cache import cache
from django.test import SimpleTestCase
import json
from io import BytesIO
from urllib.error import HTTPError, URLError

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
                self.assertEqual(redact_secrets(secret), secret[:4] + "*" * (len(secret) - 4))

    def test_bearer_and_assignments(self):
        for prefix in ("Bearer ", "password=", "secret: ", "token=", "api_key=", '"api_key": "'):
            with self.subTest(prefix=prefix):
                self.assertEqual(redact_secrets(prefix + "abcd12345678"), prefix + "abcd********")

    def test_normal_text(self):
        text = "Missing security header at src/main.py:42. Severity low."
        self.assertEqual(redact_secrets(text), text)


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
        self.assertEqual(context["finding_data"]["description"], "password=abcd********")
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
        self.assertEqual(description, "----" + "*" * 496)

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
        self.enterContext(override_settings(MEDIA_ROOT=self.enterContext(TemporaryDirectory())))
        self.enterContext(patch("main_app.tasks.summarize_scan", side_effect=RuntimeError("unexpected")))
        with self.assertLogs("main_app.tasks", level="ERROR"):
            run_scan.run(self.scan.pk)
        report = Report.objects.get(scan=self.scan)
        with report.pdf_file.open("rb") as pdf:
            self.assertEqual(pdf.read(5), b"%PDF-")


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
    def test_verified_email_links_existing_account(self, verify_google):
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

        self.assertEqual(res.status_code, 200)
        user.refresh_from_db()
        self.assertEqual(user.google_sub, 'google-sub-3')
        self.assertTrue(user.has_usable_password())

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
        media_root = self.enterContext(TemporaryDirectory())
        self.enterContext(override_settings(MEDIA_ROOT=media_root))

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
