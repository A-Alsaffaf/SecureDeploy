from django.contrib.auth import get_user_model
from rest_framework.test import APITestCase

from .models import Feedback, Project, Scan

User = get_user_model()


class MyFeedbackAPITests(APITestCase):
    def setUp(self):
        self.owner = User.objects.create_user(username='feedback-owner', password='test-password')
        self.other = User.objects.create_user(username='feedback-other', password='test-password')
        self.staff = User.objects.create_user(username='feedback-staff', password='test-password', is_staff=True)
        project = Project.objects.create(owner=self.owner, name='Mine', description='d', zip_file='projects/mine.zip')
        other_project = Project.objects.create(owner=self.other, name='Other', description='d', zip_file='projects/other.zip')
        self.scan = Scan.objects.create(project=project, level='basic')
        self.other_scan = Scan.objects.create(project=other_project, level='basic')
        self.owned = Feedback.objects.create(user=self.owner, type='rating', stars=4, scan=self.scan)
        self.foreign = Feedback.objects.create(user=self.other, type='issue', message='Other feedback')
        self.client.force_authenticate(self.owner)

    def test_history_only_contains_own_feedback_newest_first(self):
        newest = Feedback.objects.create(user=self.owner, type='proposal', message='An improvement')
        response = self.client.get('/api/feedback/mine/')
        self.assertEqual(response.status_code, 200)
        self.assertEqual([item['id'] for item in response.data], [newest.pk, self.owned.pk])
        self.assertEqual(response.data[0]['admin_status'], 'new')

    def test_staff_history_is_also_owner_only(self):
        mine = Feedback.objects.create(user=self.staff, type='rating', stars=5)
        self.client.force_authenticate(self.staff)
        response = self.client.get('/api/feedback/mine/')
        self.assertEqual(response.status_code, 200)
        self.assertEqual([item['id'] for item in response.data], [mine.pk])

    def test_signed_out_history_and_submission_require_login(self):
        self.client.force_authenticate(None)
        self.assertEqual(self.client.get('/api/feedback/mine/').status_code, 401)
        self.assertEqual(self.client.post('/api/feedback/submit/', {}, format='json').status_code, 401)

    def test_empty_history_and_read_only_endpoint(self):
        self.client.force_authenticate(self.staff)
        self.assertEqual(self.client.get('/api/feedback/mine/').data, [])
        for method in ['post', 'put', 'patch', 'delete']:
            self.assertEqual(getattr(self.client, method)('/api/feedback/mine/').status_code, 405)

    def test_submit_rating_then_find_it_in_own_history(self):
        response = self.client.post('/api/feedback/submit/', {
            'type': 'rating', 'stars': 5, 'scan': self.scan.pk, 'message': 'Useful scan',
            'user': self.other.pk, 'admin_status': 'resolved',
        }, format='json')
        self.assertEqual(response.status_code, 201)
        item = Feedback.objects.get(pk=response.data['id'])
        self.assertEqual(item.user, self.owner)
        self.assertEqual(item.admin_status, 'new')
        history = self.client.get('/api/feedback/mine/')
        self.assertEqual(history.data[0]['id'], item.pk)
        self.assertEqual(history.data[0]['scan'], self.scan.pk)

    def test_rating_bounds_and_missing_stars(self):
        for stars in [0, 6, -1, None]:
            response = self.client.post('/api/feedback/submit/', {'type': 'rating', 'stars': stars}, format='json')
            self.assertEqual(response.status_code, 400)
            self.assertIn('stars', response.data)
        for stars in [1, 5]:
            self.assertEqual(self.client.post('/api/feedback/submit/', {'type': 'rating', 'stars': stars}, format='json').status_code, 201)

    def test_issues_and_proposals_require_message_and_reject_stars(self):
        for kind in ['issue', 'proposal']:
            for message in ['', '   ', None]:
                response = self.client.post('/api/feedback/submit/', {'type': kind, 'message': message}, format='json')
                self.assertEqual(response.status_code, 400)
                self.assertIn('message', response.data)
            response = self.client.post('/api/feedback/submit/', {'type': kind, 'message': 'Some feedback', 'stars': 3}, format='json')
            self.assertEqual(response.status_code, 400)
            self.assertIn('stars', response.data)
            self.assertEqual(self.client.post('/api/feedback/submit/', {'type': kind, 'message': 'Some feedback', 'scan': None}, format='json').status_code, 201)

    def test_cannot_attach_another_users_scan(self):
        for user in [self.owner, self.staff]:
            self.client.force_authenticate(user)
            response = self.client.post('/api/feedback/submit/', {'type': 'rating', 'stars': 4, 'scan': self.other_scan.pk}, format='json')
            self.assertEqual(response.status_code, 400)
            self.assertIn('scan', response.data)

    def test_user_history_reflects_staff_status_updates(self):
        self.client.force_authenticate(self.staff)
        response = self.client.put(f'/api/feedback/{self.owned.pk}/', {'admin_status': 'reviewed'}, format='json')
        self.assertEqual(response.status_code, 200)
        self.client.force_authenticate(self.owner)
        self.assertEqual(self.client.get('/api/feedback/mine/').data[0]['admin_status'], 'reviewed')

    def test_regular_users_cannot_read_or_update_staff_feedback_routes(self):
        self.assertEqual(self.client.get('/api/feedback/').status_code, 403)
        self.assertEqual(self.client.put(f'/api/feedback/{self.owned.pk}/', {'admin_status': 'resolved'}, format='json').status_code, 403)
