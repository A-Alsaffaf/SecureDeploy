from django.conf import settings
from rest_framework import permissions, serializers, status
from rest_framework.response import Response
from rest_framework.throttling import SimpleRateThrottle
from rest_framework.views import APIView

from .ai import AIServiceError, generate_reply


FAQ_INSTRUCTIONS = """Answer public questions about SecureDeploy briefly, using only
the product facts below. If the facts do not answer a product question, say that
the information is unavailable. For unrelated questions, offer to explain a
SecureDeploy feature. You have no access to accounts or private scan results.
Reply in the language the user wrote in, English or Arabic.

Product facts:
- Users can sign up, sign in, and create projects.
- Signed-in users can request a scan for their project and view its status.
- Scan findings include a title, severity, and description.
- A scan report can be downloaded as a PDF.
- Scan levels are basic and advanced.
- A scan's score, when available, is between 0 and 100.
- Scan statuses are queued, running, completed, partial, and failed.
- Finding severities are critical, high, medium, low, and info.
- Finding statuses are open, fixed, false positive, and accepted risk.
- PDFs include scan level, status, score, finding descriptions, source tools,
  locations, CVE/CWE identifiers, and available AI summaries and explanations.
- Signed-in users can submit rating, issue, or proposal feedback, optionally
  linked to their own scan.
- This FAQ has no pricing information.
"""


class FAQQuestion(serializers.Serializer):
    question = serializers.CharField(max_length=1000)


class FAQThrottle(SimpleRateThrottle):
    scope = "public_faq"
    rate = "10/min"

    def get_cache_key(self, request, view):
        if request.user.is_authenticated:
            ident = f"user:{request.user.pk}"
        else:
            ident = f"ip:{request.META.get('REMOTE_ADDR', 'unknown')}"
        return self.cache_format % {
            "scope": self.scope,
            "ident": ident,
        }


class FAQView(APIView):
    permission_classes = [permissions.AllowAny]
    throttle_classes = [FAQThrottle]

    def post(self, request):
        question = FAQQuestion(data=request.data)
        question.is_valid(raise_exception=True)
        try:
            answer = generate_reply(
                model=settings.LANDING_BOT_MODEL,
                instructions=FAQ_INSTRUCTIONS,
                message=question.validated_data["question"],
            )
        except AIServiceError:
            return Response(
                {"detail": "The assistant is temporarily unavailable."},
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )
        return Response({"answer": answer})
