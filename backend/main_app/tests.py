from django.contrib.auth import get_user_model
from rest_framework.test import APITestCase
from unittest.mock import patch

User = get_user_model()

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings

from .models import Project, Scan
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

    @patch('main_app.views.verify_google_credential')
    def test_duplicate_google_name_gets_suffix(self, verify_google):
        User.objects.create_user('New Google User', password=PW)
        verify_google.return_value = {
            'sub': 'google-sub-5',
            'email': 'new.user@example.com',
            'name': 'New Google User',
            'email_verified': True,
        }

        res = self.post_google()

        self.assertEqual(res.status_code, 200)
        self.assertTrue(User.objects.filter(username='New Google User1').exists())
        
@override_settings(CELERY_TASK_ALWAYS_EAGER=True)
class RunScanTaskTests(TestCase):
    def setUp(self):
        user = get_user_model().objects.create_user(username='tester', password='pass12345')
        project = Project.objects.create(
            owner=user,
            name='Demo',
            description='Test project',
            zip_file='projects/demo.zip',
        )
        self.scan = Scan.objects.create(project=project)

    def test_scan_goes_from_queued_to_completed(self):
        self.assertEqual(self.scan.status, 'queued')
        run_scan.delay(self.scan.id)
        self.scan.refresh_from_db()
        self.assertEqual(self.scan.status, 'completed')
        self.assertIsNotNone(self.scan.started_at)
        self.assertIsNotNone(self.scan.finished_at)

    def test_finished_scan_is_not_run_again(self):
        self.scan.status = 'completed'
        self.scan.save()
        run_scan.delay(self.scan.id)
        self.scan.refresh_from_db()
        self.assertIsNone(self.scan.started_at)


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
