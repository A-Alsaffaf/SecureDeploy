from django.contrib.auth import get_user_model
from rest_framework.test import APITestCase, APITransactionTestCase
from tempfile import TemporaryDirectory
from unittest.mock import patch

User = get_user_model()

from django.contrib.auth import get_user_model
from django.test import override_settings

from .models import Finding, Project, Report, Scan
from .tasks import run_scan

PW = 'S3cure-pass!'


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
