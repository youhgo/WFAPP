from typing import Any, Dict, List, Optional

try:
    from .dfir_tools import DfirToolbox
    from .llm_client import OpenAICompatibleClient
except ImportError:
    from dfir_tools import DfirToolbox
    from llm_client import OpenAICompatibleClient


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
    tools = toolbox.get_openai_tools_schema()
    messages: List[Dict[str, Any]] = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": task_prompt},
    ]

    used_model = model or client.fast_model
    steps = 0

    for step in range(max_steps):
        steps = step + 1
        response = client.chat(messages=messages, tools=tools, model=used_model)
        choice = (response.get("choices") or [{}])[0]
        msg = choice.get("message") or {}
        messages.append(msg)

        tool_calls = msg.get("tool_calls") or []
        if not tool_calls:
            return {
                "agent": role_name,
                "model": used_model,
                "steps": steps,
                "findings": (msg.get("content") or "").strip(),
            }

        for tc in tool_calls:
            fn_info = tc.get("function") or {}
            fn_name = fn_info.get("name", "")
            fn_args = fn_info.get("arguments", "{}")
            tool_result = toolbox.execute_tool(fn_name, fn_args)
            messages.append({
                "role": "tool",
                "tool_call_id": tc.get("id", fn_name),
                "content": tool_result,
            })

    # Force final summary if max_steps reached
    messages.append({
        "role": "user",
        "content": "Synthesize your findings so far with exact file/timestamp evidence. Do not call more tools.",
    })
    final_resp = client.chat(messages=messages, tools=None, model=used_model)
    final_msg = ((final_resp.get("choices") or [{}])[0]).get("message") or {}
    return {
        "agent": role_name,
        "model": used_model,
        "steps": steps,
        "findings": (final_msg.get("content") or "").strip(),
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
        "Use the provided tools (list_artifacts, get_system_summary, query_csv, query_timeline, search_ioc) to verify facts "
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

    tools = toolbox.get_openai_tools_schema()
    used_model = model or client.model
    tools_used: List[str] = []

    for _ in range(max_steps):
        response = client.chat(messages=messages, tools=tools, model=used_model)
        choice = (response.get("choices") or [{}])[0]
        msg = choice.get("message") or {}
        messages.append(msg)

        tool_calls = msg.get("tool_calls") or []
        if not tool_calls:
            return {
                "reply": (msg.get("content") or "").strip(),
                "tools_used": list(dict.fromkeys(tools_used)),
            }

        for tc in tool_calls:
            fn_info = tc.get("function") or {}
            fn_name = fn_info.get("name", "")
            fn_args = fn_info.get("arguments", "{}")
            tools_used.append(fn_name)
            tool_result = toolbox.execute_tool(fn_name, fn_args)
            messages.append({
                "role": "tool",
                "tool_call_id": tc.get("id", fn_name),
                "content": tool_result,
            })

    messages.append({
        "role": "user",
        "content": "Answer the analyst now using the evidence gathered so far. Do not call more tools.",
    })
    final_resp = client.chat(messages=messages, tools=None, model=used_model)
    final_msg = ((final_resp.get("choices") or [{}])[0]).get("message") or {}
    return {
        "reply": (final_msg.get("content") or "").strip(),
        "tools_used": list(dict.fromkeys(tools_used)),
    }
