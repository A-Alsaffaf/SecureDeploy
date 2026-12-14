import json
import os
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


class AIServiceError(Exception):
    """Raised when Gemini cannot return a usable answer."""


def generate_reply(*, model, instructions, message):
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        raise AIServiceError("The Gemini API key is missing.")

    url = (
        "https://generativelanguage.googleapis.com/v1beta/"
        f"models/{model}:generateContent"
    )
    payload = {
        "generationConfig": {"maxOutputTokens": 2048},
        "systemInstruction": {"parts": [{"text": instructions}]},
        "contents": [{"role": "user", "parts": [{"text": message}]}],
    }
    request = Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "x-goog-api-key": api_key},
    )

    for attempt in range(2):
        try:
            with urlopen(request, timeout=30) as response:
                result = json.load(response)
                if not isinstance(result, dict):
                    raise ValueError("Invalid Gemini response")
            break
        except HTTPError as error:
            transient = error.code == 429 or 500 <= error.code < 600
            error.close()
            if attempt == 0 and transient:
                time.sleep(1)
                continue
            raise AIServiceError(f"Gemini returned HTTP {error.code}.") from error
        except (URLError, TimeoutError, ValueError) as error:
            timeout = isinstance(error, TimeoutError) or (
                isinstance(error, URLError) and isinstance(error.reason, TimeoutError)
            )
            if attempt == 0 and timeout:
                time.sleep(1)
                continue
            raise AIServiceError("Could not read a response from Gemini.") from error

    try:
        for candidate in result.get("candidates", []):
            if candidate.get("finishReason") not in ("STOP", "MAX_TOKENS"):
                continue
            parts = candidate.get("content", {}).get("parts", [])
            answer = "".join(
                part.get("text", "") for part in parts if not part.get("thought")
            ).strip()
            if answer:
                return answer
    except (AttributeError, TypeError) as error:
        raise AIServiceError("Could not read a response from Gemini.") from error

    raise AIServiceError("Gemini returned no answer.")
