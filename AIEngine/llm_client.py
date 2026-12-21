import json
import os
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional

_RETRYABLE_HTTP_CODES = {429, 502, 503, 504}


class OpenAICompatibleClient:
    """
    Minimal, zero-dependency OpenAI-compatible Chat Completions client.
    Works with Ollama, vLLM, LiteLLM, LM Studio, OpenAI, Google Gemini (OpenAI endpoint), Mistral, etc.
    Configured via environment variables:
      - LLM_BASE_URL (e.g. http://host.docker.internal:11434/v1)
      - LLM_API_KEY
      - LLM_MODEL
      - LLM_FAST_MODEL (optional, defaults to LLM_MODEL)
      - LLM_TIMEOUT (optional, defaults to 120s)
    """

    def __init__(
        self,
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        fast_model: Optional[str] = None,
        timeout: Optional[int] = None,
    ):
        self.base_url = (base_url or os.environ.get("LLM_BASE_URL", "")).strip().strip('"').strip("'").rstrip("/")
        self.api_key = (api_key or os.environ.get("LLM_API_KEY", "ollama")).strip().strip('"').strip("'")
        self.model = (model or os.environ.get("LLM_MODEL", "")).strip().strip('"').strip("'")
        self.fast_model = (fast_model or os.environ.get("LLM_FAST_MODEL", "")).strip().strip('"').strip("'") or self.model
        raw_timeout = timeout if timeout is not None else (os.environ.get("LLM_TIMEOUT") or "120")
        self.timeout = int(str(raw_timeout).strip().strip('"').strip("'") or "120")

    def is_configured(self) -> bool:
        return bool(self.base_url and self.model)

    def list_models(self) -> List[str]:
        """Query GET /models on the OpenAI-compatible endpoint to verify connectivity and model IDs."""
        if not self.base_url:
            raise RuntimeError("LLM_BASE_URL is not configured.")
        endpoint = f"{self.base_url}/models"
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "User-Agent": "WFAPP-AIEngine/1.0",
        }
        req = urllib.request.Request(endpoint, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=min(self.timeout, 30)) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="ignore")
            raise RuntimeError(f"LLM HTTP {e.code} from {endpoint}: {err_body}") from e
        except (urllib.error.URLError, TimeoutError) as e:
            reason = getattr(e, "reason", str(e))
            raise RuntimeError(f"Cannot reach LLM endpoint {endpoint}: {reason}") from e

        items = data.get("data") if isinstance(data, dict) else []
        return [str(m.get("id")) for m in (items or []) if isinstance(m, dict) and m.get("id")]

    def chat(
        self,
        messages: List[Dict[str, Any]],
        tools: Optional[List[Dict[str, Any]]] = None,
        model: Optional[str] = None,
        temperature: float = 0.1,
        max_retries: int = 3,
    ) -> Dict[str, Any]:
        if not self.is_configured():
            raise RuntimeError(
                "LLM is not configured. Set LLM_BASE_URL and LLM_MODEL in your .env file."
            )

        target_model = model or self.model
        endpoint = f"{self.base_url}/chat/completions"
        payload: Dict[str, Any] = {
            "model": target_model,
            "messages": messages,
            "temperature": temperature,
        }
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"

        body = json.dumps(payload).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}",
            "User-Agent": "WFAPP-AIEngine/1.0",
        }

        last_err: Optional[Exception] = None
        for attempt in range(max_retries + 1):
            req = urllib.request.Request(endpoint, data=body, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    return json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as e:
                err_body = e.read().decode("utf-8", errors="ignore")
                if e.code in _RETRYABLE_HTTP_CODES and attempt < max_retries:
                    retry_after = e.headers.get("Retry-After") if e.headers else None
                    try:
                        delay = max(1.0, min(float(retry_after), 30.0)) if retry_after else (2.0 ** (attempt + 1))
                    except ValueError:
                        delay = 2.0 ** (attempt + 1)
                    time.sleep(delay)
                    last_err = RuntimeError(f"LLM HTTP {e.code} from {endpoint}: {err_body}")
                    continue
                raise RuntimeError(f"LLM HTTP {e.code} from {endpoint}: {err_body}") from e
            except (urllib.error.URLError, TimeoutError) as e:
                reason = getattr(e, "reason", str(e))
                if attempt < max_retries:
                    time.sleep(2.0 ** attempt)
                    last_err = RuntimeError(f"Cannot reach LLM endpoint {endpoint}: {reason}")
                    continue
                raise RuntimeError(f"Cannot reach LLM endpoint {endpoint}: {reason}") from e

        raise last_err or RuntimeError(f"LLM request failed against {endpoint}")
