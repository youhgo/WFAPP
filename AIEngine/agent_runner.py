from typing import Any, Dict, List, Optional, Tuple

try:
    from .dfir_tools import DfirToolbox
    from .llm_client import OpenAICompatibleClient
except ImportError:
    from dfir_tools import DfirToolbox
    from llm_client import OpenAICompatibleClient


def _run_tool_loop(
    client: OpenAICompatibleClient,
    toolbox: DfirToolbox,
    messages: List[Dict[str, Any]],
    model: str,
    max_steps: int,
    exhausted_prompt: str,
) -> Tuple[str, int, List[str]]:
    """Shared tool-calling execution loop for specialist agents and interactive chat."""
    tools = toolbox.get_openai_tools_schema()
    steps = 0
    tools_used: List[str] = []

    for step in range(max_steps):
        steps = step + 1
        response = client.chat(messages=messages, tools=tools, model=model)
        choice = (response.get("choices") or [{}])[0]
        msg = choice.get("message") or {}
        if "role" not in msg:
            msg["role"] = "assistant"
        messages.append(msg)

        tool_calls = msg.get("tool_calls") or []
        if not tool_calls:
            content = (msg.get("content") or "").strip()
            if not content:
                finish_reason = choice.get("finish_reason", "unknown")
                content = f"(No text returned by model; finish_reason={finish_reason})"
            return content, steps, list(dict.fromkeys(tools_used))

        for idx, tc in enumerate(tool_calls):
            fn_info = tc.get("function") or {}
            fn_name = fn_info.get("name", "")
            fn_args = fn_info.get("arguments", "{}")
            tools_used.append(fn_name)
            tool_result = toolbox.execute_tool(fn_name, fn_args)
            call_id = tc.get("id") or f"call_{step}_{idx}_{fn_name}"
            messages.append({
                "role": "tool",
                "tool_call_id": call_id,
                "content": tool_result,
            })

    messages.append({"role": "user", "content": exhausted_prompt})
    final_resp = client.chat(messages=messages, tools=None, model=model)
    final_choice = (final_resp.get("choices") or [{}])[0]
    final_msg = final_choice.get("message") or {}
    content = (final_msg.get("content") or "").strip()
    if not content:
        content = f"(No text returned after max_steps={max_steps}; finish_reason={final_choice.get('finish_reason', 'unknown')})"
    return content, steps, list(dict.fromkeys(tools_used))


def run_dfir_agent(
    client: OpenAICompatibleClient,
    toolbox: DfirToolbox,
    role_name: str,
    system_prompt: str,
    task_prompt: str,
    model: Optional[str] = None,
    max_steps: int = 8,
) -> Dict[str, Any]:
    """
    Runs a single DFIR specialist agent with tool-calling until it produces a final analysis
    or reaches max_steps.
    """
    messages: List[Dict[str, Any]] = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": task_prompt},
    ]
    used_model = model or client.fast_model
    findings, steps, _ = _run_tool_loop(
        client=client,
        toolbox=toolbox,
        messages=messages,
        model=used_model,
        max_steps=max_steps,
        exhausted_prompt="Synthesize your findings so far with exact file/timestamp evidence. Do not call more tools.",
    )
    return {
        "agent": role_name,
        "model": used_model,
        "steps": steps,
        "findings": findings,
    }


def run_dfir_chat_turn(
    client: OpenAICompatibleClient,
    toolbox: DfirToolbox,
    history: List[Dict[str, str]],
    user_message: str,
    report_context: str = "",
    model: Optional[str] = None,
    max_steps: int = 6,
) -> Dict[str, Any]:
    """
    Executes a single interactive DFIR chat turn with tool-calling over the machine's parsed data.
    """
    if not client.is_configured():
        raise RuntimeError("LLM is not configured. Set LLM_BASE_URL and LLM_MODEL in your .env file.")

    sys_prompt = (
        "You are an interactive DFIR AI Investigator assisting an analyst on a parsed Linux (UAC) or Windows (ORC/KAPE) machine. "
        "Use the provided tools (list_artifacts, get_system_summary, query_csv, aggregate_artifact, query_timeline, search_ioc) to verify facts "
        "before answering. Always cite exact filenames, timestamps, users, PIDs, IPs, or commands. "
        "Never fabricate evidence. Respond concisely in French Markdown."
    )
    if report_context:
        sys_prompt += f"\n\nExisting AI Report Summary for context:\n{report_context[:4000]}"

    messages: List[Dict[str, Any]] = [{"role": "system", "content": sys_prompt}]
    for item in history[-12:]:
        role = item.get("role")
        content = item.get("content", "")
        if role in ("user", "assistant") and content:
            messages.append({"role": role, "content": content})

    messages.append({"role": "user", "content": user_message})
    used_model = model or client.model
    reply, _, tools_used = _run_tool_loop(
        client=client,
        toolbox=toolbox,
        messages=messages,
        model=used_model,
        max_steps=max_steps,
        exhausted_prompt="Answer the analyst now using the evidence gathered so far. Do not call more tools.",
    )
    return {
        "reply": reply,
        "tools_used": tools_used,
    }
