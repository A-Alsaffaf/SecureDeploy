from datetime import date, datetime, time, timedelta, timezone as datetime_timezone
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APITestCase
from rest_framework_simplejwt.tokens import AccessToken

from .finding_store import save_findings
from .models import Feedback, Finding, Project, Scan
from .owasp import CWE_TABLE, OWASP_NAMES, cwe_name, owasp_category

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


class CweLookupTests(SimpleTestCase):
    def test_known_cwes_map_to_their_category(self):
        self.assertEqual(owasp_category(['CWE-89']), 'A03:2021')
        self.assertEqual(owasp_category(['CWE-798']), 'A07:2021')
        self.assertEqual(owasp_category(['CWE-259']), 'A07:2021')

    def test_unknown_cwes_stay_empty(self):
        self.assertEqual(owasp_category(['CWE-506']), '')
        self.assertEqual(owasp_category(['CWE-9999']), '')
        self.assertEqual(owasp_category(['']), '')
        self.assertEqual(owasp_category([]), '')

    def test_first_cwe_with_a_category_wins(self):
        self.assertEqual(owasp_category(['CWE-506', 'CWE-79', 'CWE-798']), 'A03:2021')

    def test_names(self):
        self.assertEqual(cwe_name('CWE-798'), 'Use of Hard-coded Credentials')
        self.assertEqual(cwe_name('CWE-506'), 'Embedded Malicious Code')
        self.assertEqual(cwe_name('CWE-9999'), '')

    def test_every_category_in_the_table_has_a_name(self):
        categories = {category for category, name in CWE_TABLE.values() if category}
        self.assertEqual(categories, set(OWASP_NAMES))


class SaveFindingsOwaspTests(TestCase):
    def test_owasp_category_is_filled_when_findings_are_saved(self):
        owner = User.objects.create_user(username='store-owner')
        project = Project.objects.create(
            owner=owner, name='Project', description='Store test', zip_file='projects/example.zip',
        )
        scan = Scan.objects.create(project=project)

        save_findings(scan, 'semgrep', [
            {'title': 'SQL', 'severity': 'high', 'cwe': 'CWE-89', 'cwes': ['CWE-89']},
            {'title': 'Malware', 'severity': 'critical', 'cwe': 'CWE-506', 'cwes': ['CWE-506']},
            {'title': 'Fallback', 'severity': 'low', 'cwe': 'CWE-506', 'cwes': ['CWE-506', 'CWE-798']},
            {'title': 'No CWE', 'severity': 'info', 'cwe': '', 'cwes': []},
        ])

        saved = dict(Finding.objects.filter(scan=scan).values_list('title', 'owasp_category'))
        self.assertEqual(saved, {
            'SQL': 'A03:2021', 'Malware': '', 'Fallback': 'A07:2021', 'No CWE': '',
        })


class AdminAnalyticsCommonRisksTests(APITestCase):
    def setUp(self):
        self.url = reverse('admin-analytics-common-risks')

    def make_staff(self):
        staff = User.objects.create_user(username='risks-admin', is_staff=True)
        self.client.force_authenticate(staff)
        return staff

    def make_scan(self, name):
        owner = User.objects.create_user(username=f'{name}-owner')
        project = Project.objects.create(
            owner=owner, name=name, description='Risks test', zip_file='projects/example.zip',
        )
        return Scan.objects.create(project=project, status='completed')

    def add_findings(self, scan, cwe, count):
        for _ in range(count):
            Finding.objects.create(
                scan=scan, tool='semgrep', title='Finding', severity='high',
                cwe=cwe, cwes=[cwe] if cwe else [], owasp_category=owasp_category([cwe]),
            )

    def test_counts_findings_and_projects_affected(self):
        self.make_staff()
        first = self.make_scan('first')
        second_scan_same_project = Scan.objects.create(project=first.project, status='completed')
        other = self.make_scan('other')
        self.add_findings(first, 'CWE-798', 3)
        self.add_findings(second_scan_same_project, 'CWE-798', 1)
        self.add_findings(other, 'CWE-798', 1)
        self.add_findings(other, 'CWE-89', 2)
        self.add_findings(other, 'CWE-506', 1)

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data['top_cwes'], [
            {'cwe': 'CWE-798', 'findings': 5, 'projects': 2, 'name': 'Use of Hard-coded Credentials'},
            {'cwe': 'CWE-89', 'findings': 2, 'projects': 1, 'name': cwe_name('CWE-89')},
            {'cwe': 'CWE-506', 'findings': 1, 'projects': 1, 'name': 'Embedded Malicious Code'},
        ])
        self.assertEqual(response.data['top_owasp_categories'], [
            {'owasp_category': 'A07:2021', 'findings': 5, 'projects': 2,
             'name': 'Identification and Authentication Failures'},
            {'owasp_category': 'A03:2021', 'findings': 2, 'projects': 1, 'name': 'Injection'},
        ])

    def test_unknown_cwe_is_listed_with_an_empty_name(self):
        self.make_staff()
        self.add_findings(self.make_scan('unknown'), 'CWE-9999', 1)
        response = self.client.get(self.url)
        self.assertEqual(response.data['top_cwes'], [
            {'cwe': 'CWE-9999', 'findings': 1, 'projects': 1, 'name': ''},
        ])
        self.assertEqual(response.data['top_owasp_categories'], [])

    def test_findings_without_a_cwe_are_ignored(self):
        self.make_staff()
        self.add_findings(self.make_scan('no-cwe'), '', 3)
        response = self.client.get(self.url)
        self.assertEqual(response.data, {'top_cwes': [], 'top_owasp_categories': []})

    def test_only_the_top_10_cwes_are_returned_most_common_first(self):
        self.make_staff()
        scan = self.make_scan('many')
        for number in range(1, 13):
            self.add_findings(scan, f'CWE-{9000 + number}', number)
        response = self.client.get(self.url)
        counts = [row['findings'] for row in response.data['top_cwes']]
        self.assertEqual(counts, [12, 11, 10, 9, 8, 7, 6, 5, 4, 3])

    def test_ties_are_sorted_by_cwe(self):
        self.make_staff()
        scan = self.make_scan('ties')
        self.add_findings(scan, 'CWE-89', 1)
        self.add_findings(scan, 'CWE-79', 1)
        response = self.client.get(self.url)
        self.assertEqual([row['cwe'] for row in response.data['top_cwes']], ['CWE-79', 'CWE-89'])

    def test_normal_user_is_forbidden(self):
        self.client.force_authenticate(User.objects.create_user(username='risks-user'))
        self.assertEqual(self.client.get(self.url).status_code, 403)

    def test_signed_out_user_requires_authentication(self):
        self.assertEqual(self.client.get(self.url).status_code, 401)

    def test_endpoint_is_read_only(self):
        self.make_staff()
        self.assertEqual(self.client.post(self.url).status_code, 405)

    def test_uses_a_fixed_number_of_queries(self):
        self.make_staff()
        scan = self.make_scan('queries')
        self.add_findings(scan, 'CWE-89', 5)
        self.add_findings(scan, 'CWE-798', 5)
        with self.assertNumQueries(2):
            self.client.get(self.url)
