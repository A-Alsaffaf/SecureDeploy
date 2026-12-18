from datetime import date, datetime, time, timedelta, timezone as datetime_timezone
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APITestCase
from rest_framework_simplejwt.tokens import AccessToken

from .models import Feedback, Finding, Project, Scan

User = get_user_model()


@override_settings(TIME_ZONE='Asia/Bahrain')
class AdminAnalyticsOverviewTests(APITestCase):
    def setUp(self):
        self.url = reverse('admin-analytics-overview')
        self.today = date(2026, 12, 19)
        self.enterContext(patch('main_app.views.timezone.localdate', return_value=self.today))

    def make_staff(self):
        staff = User.objects.create_user(username='analytics-admin', is_staff=True)
        self.client.force_authenticate(staff)
        return staff

    def make_project(self, owner, name='Project'):
        return Project.objects.create(
            owner=owner, name=name, description='Analytics test', zip_file='projects/example.zip',
        )

    def make_scan(self, project, status='completed', created_at=None):
        scan = Scan.objects.create(project=project, status=status)
        if created_at is None:
            created_at = timezone.make_aware(datetime.combine(self.today, time(12)))
        Scan.objects.filter(pk=scan.pk).update(created_at=created_at)
        return scan

    def test_staff_gets_platform_wide_totals_and_groups(self):
        staff = self.make_staff()
        owner = User.objects.create_user(username='analytics-owner')
        staff_project = self.make_project(staff, 'Staff project')
        other_project = self.make_project(owner, 'Other project')
        scans = [
            self.make_scan(staff_project, 'completed'),
            self.make_scan(other_project, 'completed'),
            self.make_scan(other_project, 'partial'),
            self.make_scan(other_project, 'failed'),
            self.make_scan(other_project, 'queued'),
            self.make_scan(other_project, 'running'),
        ]
        for severity in ['critical', 'critical', 'high', 'medium', 'low', 'info']:
            Finding.objects.create(scan=scans[1], tool='semgrep', title='Finding', severity=severity)
        Feedback.objects.create(user=staff, type='rating', stars=4)
        Feedback.objects.create(user=owner, type='rating', stars=5)
        Feedback.objects.create(user=owner, type='issue', message='Issue')
        Feedback.objects.create(user=owner, type='proposal', message='Proposal')

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data['total_users'], 2)
        self.assertEqual(response.data['total_projects'], 2)
        self.assertEqual(response.data['total_scans'], 6)
        self.assertEqual(response.data['scans_by_status'], {
            'completed': 2, 'partial': 1, 'failed': 1, 'queued': 1, 'running': 1,
        })
        self.assertEqual(response.data['findings_by_severity'], {
            'critical': 2, 'high': 1, 'medium': 1, 'low': 1, 'info': 1,
        })
        self.assertEqual(response.data['average_feedback_rating'], 4.5)
        self.assertEqual(response.data['scans_per_day'][-1], {'date': '2026-12-19', 'count': 6})

    def test_normal_user_is_forbidden(self):
        user = User.objects.create_user(username='analytics-user')
        self.client.force_authenticate(user)
        with self.assertNumQueries(0):
            response = self.client.get(self.url)
        self.assertEqual(response.status_code, 403)

    def test_signed_out_user_requires_authentication(self):
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 401)

    def test_staff_can_use_a_jwt_access_token(self):
        staff = User.objects.create_user(username='jwt-admin', is_staff=True)
        self.client.credentials(HTTP_AUTHORIZATION=f'Bearer {AccessToken.for_user(staff)}')
        self.assertEqual(self.client.get(self.url).status_code, 200)

    def test_empty_database_returns_zeros_and_30_dates(self):
        # An unsaved staff user permits testing a genuinely empty users table.
        self.client.force_authenticate(User(username='empty-admin', is_staff=True))
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 200)
        for key in ['total_users', 'total_projects', 'total_scans', 'average_feedback_rating']:
            self.assertEqual(response.data[key], 0)
        self.assertTrue(all(value == 0 for value in response.data['scans_by_status'].values()))
        self.assertTrue(all(value == 0 for value in response.data['findings_by_severity'].values()))
        expected_days = [
            {'date': (self.today - timedelta(days=29) + timedelta(days=offset)).isoformat(), 'count': 0}
            for offset in range(30)
        ]
        self.assertEqual(response.data['scans_per_day'], expected_days)

    def test_chart_uses_local_days_and_excludes_dates_outside_window(self):
        project = self.make_project(self.make_staff())
        first_day = self.today - timedelta(days=29)
        start = timezone.make_aware(datetime.combine(first_day, time.min))
        end = timezone.make_aware(datetime.combine(self.today + timedelta(days=1), time.min))
        for created_at in [
            start - timedelta(microseconds=1),
            start,
            start + timedelta(hours=1),
            end - timedelta(microseconds=1),
            end,
        ]:
            # Use UTC timestamps to verify Bahrain date grouping across UTC midnight.
            self.make_scan(project, created_at=created_at.astimezone(datetime_timezone.utc))

        response = self.client.get(self.url)
        days = response.data['scans_per_day']
        self.assertEqual(response.data['total_scans'], 5)
        self.assertEqual(len(days), 30)
        self.assertEqual(days[0], {'date': first_day.isoformat(), 'count': 2})
        self.assertEqual(days[-1], {'date': self.today.isoformat(), 'count': 1})
        self.assertEqual(sum(row['count'] for row in days), 3)
        self.assertTrue(all(row['count'] == 0 for row in days[1:-1]))

    def test_average_excludes_non_rating_feedback(self):
        staff = self.make_staff()
        Feedback.objects.create(user=staff, type='issue', stars=1, message='Legacy issue')
        Feedback.objects.create(user=staff, type='rating', stars=5)
        self.assertEqual(self.client.get(self.url).data['average_feedback_rating'], 5)

    def test_no_ratings_returns_zero(self):
        staff = self.make_staff()
        Feedback.objects.create(user=staff, type='issue', message='An issue')
        self.assertEqual(self.client.get(self.url).data['average_feedback_rating'], 0)

    def test_missing_groups_return_zero(self):
        project = self.make_project(self.make_staff())
        scan = self.make_scan(project, 'completed')
        Finding.objects.create(scan=scan, tool='semgrep', title='One high finding', severity='high')
        data = self.client.get(self.url).data
        self.assertEqual(data['scans_by_status']['completed'], 1)
        self.assertEqual(data['scans_by_status']['partial'], 0)
        self.assertEqual(data['scans_by_status']['failed'], 0)
        self.assertEqual(data['findings_by_severity']['high'], 1)
        self.assertEqual(data['findings_by_severity']['critical'], 0)
        self.assertEqual(data['findings_by_severity']['info'], 0)

    def test_aggregates_use_a_fixed_number_of_queries(self):
        project = self.make_project(self.make_staff())
        for offset in range(30):
            self.make_scan(project, created_at=timezone.make_aware(
                datetime.combine(self.today - timedelta(days=offset), time(12)),
            ))
        with self.assertNumQueries(6):
            response = self.client.get(self.url)
        self.assertEqual(sum(row['count'] for row in response.data['scans_per_day']), 30)

    def test_endpoint_is_read_only(self):
        self.make_staff()
        for method in ['post', 'put', 'patch', 'delete']:
            with self.subTest(method=method):
                self.assertEqual(getattr(self.client, method)(self.url, {}, format='json').status_code, 405)
