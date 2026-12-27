import io
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory

from django.contrib.auth import get_user_model
from django.core.files.base import ContentFile
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import override_settings
from rest_framework.test import APITestCase

from .models import Project, Report, Scan

User = get_user_model()


def project_zip(name='project.zip'):
    content = io.BytesIO()
    with zipfile.ZipFile(content, 'w') as archive:
        archive.writestr('app.py', 'print("hello")')
    return SimpleUploadedFile(name, content.getvalue(), content_type='application/zip')


class ProjectPagesAPITests(APITestCase):
    def setUp(self):
        media = self.enterContext(TemporaryDirectory())
        self.enterContext(override_settings(MEDIA_ROOT=media))
        self.owner = User.objects.create_user(username='project-owner', password='test-password')
        self.other = User.objects.create_user(username='project-other', password='test-password')
        self.staff = User.objects.create_user(username='project-staff', password='test-password', is_staff=True)
        self.project = Project.objects.create(owner=self.owner, name='Mine', description='My project', zip_file=project_zip())
        self.other_project = Project.objects.create(owner=self.other, name='Other', description='Other project', zip_file=project_zip())
        self.url = f'/api/projects/{self.project.pk}/'
        self.client.force_authenticate(self.owner)

    def test_list_and_retrieve_only_owned_projects(self):
        response = self.client.get('/api/projects/')
        self.assertEqual(response.status_code, 200)
        self.assertEqual([row['id'] for row in response.data], [self.project.pk])
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data['owner'], self.owner.pk)

    def test_create_sets_owner_and_validates_archive(self):
        response = self.client.post('/api/projects/', {
            'name': 'Created', 'description': 'Description', 'zip_file': project_zip(), 'owner': self.other.pk,
        }, format='multipart')
        self.assertEqual(response.status_code, 201)
        self.assertEqual(Project.objects.get(pk=response.data['id']).owner, self.owner)

    def test_patch_metadata_keeps_archive_and_owner(self):
        original_file = self.project.zip_file.name
        response = self.client.patch(self.url, {'name': 'Updated', 'owner': self.other.pk}, format='json')
        self.assertEqual(response.status_code, 200)
        self.project.refresh_from_db()
        self.assertEqual(self.project.name, 'Updated')
        self.assertEqual(self.project.owner, self.owner)
        self.assertEqual(self.project.zip_file.name, original_file)

    def test_put_accepts_full_multipart_update(self):
        response = self.client.put(self.url, {
            'name': 'Replaced', 'description': 'Updated description', 'zip_file': project_zip('replacement.zip'),
        }, format='multipart')
        self.assertEqual(response.status_code, 200)
        self.project.refresh_from_db()
        self.assertIn('replacement', self.project.zip_file.name)

    def test_patch_replaces_archive(self):
        response = self.client.patch(self.url, {'zip_file': project_zip('new.zip')}, format='multipart')
        self.assertEqual(response.status_code, 200)
        self.project.refresh_from_db()
        self.assertIn('new', self.project.zip_file.name)

    def test_replacing_archive_deletes_the_old_file(self):
        old_path = Path(self.project.zip_file.path)

        with self.captureOnCommitCallbacks(execute=True):
            response = self.client.patch(self.url, {'zip_file': project_zip('new.zip')}, format='multipart')

        self.assertEqual(response.status_code, 200)
        self.project.refresh_from_db()
        self.assertFalse(old_path.exists())
        self.assertTrue(Path(self.project.zip_file.path).exists())

    def test_metadata_update_keeps_the_archive_file(self):
        path = Path(self.project.zip_file.path)

        with self.captureOnCommitCallbacks(execute=True):
            response = self.client.patch(self.url, {'name': 'Renamed'}, format='multipart')

        self.assertEqual(response.status_code, 200)
        self.assertTrue(path.exists())

    def test_cannot_replace_archive_while_scan_is_running(self):
        Scan.objects.create(project=self.project, level='basic', status='running')
        old_name = self.project.zip_file.name

        response = self.client.patch(self.url, {'zip_file': project_zip('new.zip')}, format='multipart')

        self.assertEqual(response.status_code, 400)
        self.assertIn('cannot be replaced', str(response.data['zip_file']))
        self.project.refresh_from_db()
        self.assertEqual(self.project.zip_file.name, old_name)
        self.assertTrue(Path(self.project.zip_file.path).exists())

    def test_cannot_delete_project_with_running_scan(self):
        Scan.objects.create(project=self.project, level='basic', status='running')

        with self.captureOnCommitCallbacks(execute=True):
            response = self.client.delete(self.url)

        self.assertEqual(response.status_code, 409)
        self.assertIn('queued or running', response.data['detail'])
        self.assertTrue(Project.objects.filter(pk=self.project.pk).exists())
        self.assertTrue(Path(self.project.zip_file.path).exists())

    def test_other_users_and_staff_cannot_access_project(self):
        for user in [self.other, self.staff]:
            self.client.force_authenticate(user)
            for method in ['get', 'put', 'patch', 'delete']:
                response = getattr(self.client, method)(self.url)
                self.assertEqual(response.status_code, 404, (user.username, method))
        self.assertTrue(Project.objects.filter(pk=self.project.pk).exists())

    def test_signed_out_requests_require_login(self):
        self.client.force_authenticate(None)
        for method in ['get', 'put', 'patch', 'delete']:
            self.assertEqual(getattr(self.client, method)(self.url).status_code, 401)
        self.assertEqual(self.client.get('/api/projects/').status_code, 401)
        self.assertEqual(self.client.post('/api/projects/').status_code, 401)

    def test_delete_owned_project_and_its_scans(self):
        scan = Scan.objects.create(project=self.project, level='basic', status='completed')
        self.assertEqual(self.client.delete(self.url).status_code, 204)
        self.assertFalse(Project.objects.filter(pk=self.project.pk).exists())
        self.assertFalse(Scan.objects.filter(pk=scan.pk).exists())
        self.assertTrue(Project.objects.filter(pk=self.other_project.pk).exists())

    def test_delete_project_removes_zip_and_pdf_files(self):
        scan = Scan.objects.create(project=self.project, level='basic', status='completed')
        report = Report.objects.create(scan=scan, pdf_file=ContentFile(b'%PDF-1.4', name='scan.pdf'))
        zip_path, pdf_path = Path(self.project.zip_file.path), Path(report.pdf_file.path)
        self.assertTrue(zip_path.exists() and pdf_path.exists())

        with self.captureOnCommitCallbacks(execute=True):
            self.assertEqual(self.client.delete(self.url).status_code, 204)

        self.assertFalse(zip_path.exists())
        self.assertFalse(pdf_path.exists())
        self.assertTrue(Path(self.other_project.zip_file.path).exists())

    def test_delete_project_with_missing_file_is_ok(self):
        Path(self.project.zip_file.path).unlink()

        with self.captureOnCommitCallbacks(execute=True):
            self.assertEqual(self.client.delete(self.url).status_code, 204)

        self.assertFalse(Project.objects.filter(pk=self.project.pk).exists())

    @override_settings(SCAN_MAX_UPLOAD_BYTES=10)
    def test_size_limit_applies_to_create_and_replacement(self):
        response = self.client.post('/api/projects/', {
            'name': 'Large', 'description': 'd', 'zip_file': project_zip(),
        }, format='multipart')
        self.assertEqual(response.status_code, 400)
        self.assertIn('zip_file', response.data)
        response = self.client.patch(self.url, {'zip_file': project_zip()}, format='multipart')
        self.assertEqual(response.status_code, 400)
        self.assertIn('zip_file', response.data)

    def test_invalid_and_empty_upload_errors_are_field_errors(self):
        for filename, content in [('notes.txt', b'hello'), ('broken.zip', b'not a zip'), ('empty.zip', b'')]:
            response = self.client.patch(self.url, {
                'zip_file': SimpleUploadedFile(filename, content),
            }, format='multipart')
            self.assertEqual(response.status_code, 400)
            self.assertIn('zip_file', response.data)

    def test_missing_fields_and_long_name_are_rejected(self):
        self.assertEqual(self.client.post('/api/projects/', {}, format='multipart').status_code, 400)
        response = self.client.patch(self.url, {'name': 'x' * 121}, format='json')
        self.assertEqual(response.status_code, 400)
        self.assertIn('name', response.data)
