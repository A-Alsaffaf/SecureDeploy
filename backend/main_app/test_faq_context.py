import json
from unittest.mock import patch

from django.core.cache import cache
from rest_framework.test import APITestCase


class FAQContextTests(APITestCase):
    def setUp(self):
        cache.clear()

    @patch('main_app.faq.generate_reply', return_value='Projects, scans, findings, reports, and feedback.')
    def test_yes_includes_the_offer_it_answers(self, reply):
        history = [{'question': 'Hello', 'answer': 'Would you like me to explain a SecureDeploy feature?'}]
        response = self.client.post('/api/ai/faq/', {'question': 'yes', 'history': history}, format='json')
        self.assertEqual(response.status_code, 200)
        context = json.loads(reply.call_args.kwargs['message'])
        self.assertEqual(context, {'question': 'yes', 'conversation': history})
        self.assertIn('do not repeat the offer', reply.call_args.kwargs['instructions'])

    @patch('main_app.faq.generate_reply', return_value='Answer')
    def test_no_history_keeps_existing_question_contract(self, reply):
        self.assertEqual(self.client.post('/api/ai/faq/', {'question': 'Help'}, format='json').status_code, 200)
        self.assertEqual(reply.call_args.kwargs['message'], 'Help')

    @patch('main_app.faq.generate_reply')
    def test_history_count_and_text_limits(self, reply):
        exchange = {'question': 'Help', 'answer': 'Answer'}
        for history in [[exchange] * 5, [{'question': 'x' * 1001, 'answer': 'Answer'}], [{'question': 'Help', 'answer': 'x' * 4001}], [{'question': 'Help'}], 'invalid']:
            response = self.client.post('/api/ai/faq/', {'question': 'yes', 'history': history}, format='json')
            self.assertEqual(response.status_code, 400)
        reply.assert_not_called()

    @patch('main_app.faq.generate_reply', return_value='Answer')
    def test_requests_do_not_keep_previous_context(self, reply):
        self.client.post('/api/ai/faq/', {'question': 'yes', 'history': [{'question': 'Hello', 'answer': 'Explain features?'}]}, format='json')
        self.client.post('/api/ai/faq/', {'question': 'New question'}, format='json')
        self.assertEqual(reply.call_args.kwargs['message'], 'New question')
