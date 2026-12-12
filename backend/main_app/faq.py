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

Product facts:
- Users can sign up, sign in, and create projects.
- Signed-in users can request a scan for their project and view its status.
- Scan findings include a title, severity, and description.
- A scan report can be downloaded as a PDF.
- This FAQ has no pricing information.
"""


class FAQQuestion(serializers.Serializer):
    question = serializers.CharField(max_length=1000)


class FAQThrottle(SimpleRateThrottle):
    scope = "public_faq"
    rate = "10/min"

    def get_cache_key(self, request, view):
        return self.cache_format % {
            "scope": self.scope,
            "ident": request.META.get("REMOTE_ADDR", "unknown"),
        }


class FAQView(APIView):
    authentication_classes = []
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
