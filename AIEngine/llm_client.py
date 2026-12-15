import json
import os
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional


class OpenAICompatibleClient:
    """
    Minimal, zero-dependency OpenAI-compatible Chat Completions client.
    Works with Ollama, vLLM, LiteLLM, LM Studio, OpenAI, Mistral, etc.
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
        self.timeout = int(timeout or os.environ.get("LLM_TIMEOUT", "120"))

    def is_configured(self) -> bool:
        return bool(self.base_url and self.model)

    def chat(
        self,
        messages: List[Dict[str, Any]],
        tools: Optional[List[Dict[str, Any]]] = None,
        model: Optional[str] = None,
        temperature: float = 0.1,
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
        }
        req = urllib.request.Request(endpoint, data=body, headers=headers, method="POST")

        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="ignore")
            raise RuntimeError(f"LLM HTTP {e.code} from {endpoint}: {err_body}") from e
        except urllib.error.URLError as e:
            raise RuntimeError(f"Cannot reach LLM endpoint {endpoint}: {e.reason}") from e
