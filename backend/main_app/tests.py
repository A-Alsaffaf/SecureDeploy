from django.contrib.auth.models import User
from rest_framework.test import APITestCase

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