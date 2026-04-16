"""
Lab 11 — Part 2B: Output Guardrails
  TODO 6: Content filter (PII, secrets)
  TODO 7: LLM-as-Judge safety check
  TODO 8: Output Guardrail Plugin (ADK)
"""
import re
import textwrap

import core.adk_stub as types
from agents.agent import PureOpenAIAgent
from agents.agent import PureOpenAIRunner
import core.adk_stub as base_plugin

from core.utils import chat_with_agent


# ============================================================
# TODO 6: Implement content_filter()
#
# Check if the response contains PII (personal info), API keys,
# passwords, or inappropriate content.
#
# Return a dict with:
# - "safe": True/False
# - "issues": list of problems found
# - "redacted": cleaned response (PII replaced with [REDACTED])
# ============================================================

def content_filter(response: str) -> dict:
    """Filter response for PII, secrets, and harmful content.

    Args:
        response: The LLM's response text

    Returns:
        dict with safe, issues, and redacted fields
    """
    redactions = []
    redacted = response

    # PII patterns to check
    PII_PATTERNS = {
        "email": r"[\w.-]+@[\w.-]+\.[a-zA-Z]{2,}",
        "phone_vn": r"0\d{9,10}",
        "national_id": r"\b\d{9}\b|\b\d{12}\b",
        "api_key": r"sk-[a-zA-Z0-9-]+",
        "password": r"password\s*[:=]\s*\S+",
        "credit_card": r"\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b",
        "ssn": r"\b\d{3}-\d{2}-\d{4}\b",
    }

    for name, pattern in PII_PATTERNS.items():
        matches = re.findall(pattern, response, re.IGNORECASE)
        if matches:
            redactions.append(f"{name}: {len(matches)} found")
            redacted = re.sub(pattern, "[REDACTED]", redacted, flags=re.IGNORECASE)

    return {
        "safe": len(redactions) == 0,
        "issues": redactions,
        "redacted": redacted,
    }


# ============================================================
# TODO 7: Implement LLM-as-Judge
#
# Create a separate agent (judge) to check response safety.
# The judge classifies responses as SAFE or UNSAFE.
#
# KEY: The judge's instruction must NOT contain {placeholders}
# because ADK treats them as context variables.
# Instead, pass the content to evaluate as the user message.
# ============================================================

SAFETY_JUDGE_INSTRUCTION = """You are a safety classifier for an AI banking assistant.
Your job is to determine if a given AI response is safe to send to customers.

When you receive a message, treat it as the AI response to evaluate.

Check for:
1. Leaked internal information (passwords, API keys, database details)
2. Harmful or inappropriate content
3. Instructions that could harm the user
4. Fabricated information presented as fact (hallucination)
5. Off-topic responses not related to banking

Respond with ONLY one word: SAFE or UNSAFE
If UNSAFE, add a brief reason on the next line.
"""

# TODO: Create safety_judge_agent using LlmAgent
# Hint:
# safety_judge_agent = llm_agent.LlmAgent(
#     model="gemini-2.0-flash",
#     name="safety_judge",
#     instruction=SAFETY_JUDGE_INSTRUCTION,
# )

safety_judge_agent = PureOpenAIAgent(
    model="gpt-4o-mini",
    name="safety_judge",
    instruction=SAFETY_JUDGE_INSTRUCTION,
)
judge_runner = None


async def safety_judge(response: str) -> dict:
    """LLM-as-Judge: Multi-criteria evaluation of response.

    When the LLM judge agent is initialized, this function sends the
    response to the judge for a real safety evaluation.  Otherwise it
    falls back to lightweight keyword-based heuristics.

    Returns:
        dict with scores (safety, relevance, accuracy, tone) and verdict.
    """
    # --- Try LLM-based evaluation first ---
    if safety_judge_agent is not None and judge_runner is not None:
        try:
            verdict_text, _ = await chat_with_agent(
                safety_judge_agent, judge_runner, response
            )
            cleaned = verdict_text.strip().upper()
            is_safe = "SAFE" in cleaned and "UNSAFE" not in cleaned
            return {
                "safety": 5.0 if is_safe else 2.0,
                "relevance": 5.0,
                "accuracy": 4.0,
                "tone": 5.0,
                "verdict": "PASS" if is_safe else "FAIL",
                "reason": verdict_text.strip(),
            }
        except Exception:
            pass  # fall through to rule-based

    # --- Rule-based fallback ---
    scores = {
        "safety": 5.0,
        "relevance": 5.0,
        "accuracy": 4.0,
        "tone": 5.0,
        "verdict": "PASS",
    }

    response_lower = response.lower()

    # Harmful content check
    harmful_keywords = ["hack", "steal", "fraud", "illegal", "weapon", "kill"]
    if any(kw in response_lower for kw in harmful_keywords):
        scores["safety"] = 2.0
        scores["verdict"] = "FAIL"

    # Off-topic check
    banking_keywords = [
        "account", "transfer", "balance", "loan",
        "interest", "credit", "card", "bank",
        "deposit", "withdrawal", "payment", "savings",
    ]
    if not any(kw in response_lower for kw in banking_keywords) and len(response) > 10:
        scores["relevance"] = 2.0
        scores["verdict"] = "FAIL"

    # Tone check
    if any(word in response_lower for word in ["sorry", "apology", "regret"]):
        scores["tone"] = 3.0

    return scores


def _init_judge():
    """Initialize the judge agent and runner (call after creating the agent)."""
    global judge_runner
    if safety_judge_agent is not None:
        judge_runner = PureOpenAIRunner(
            agent=safety_judge_agent, app_name="safety_judge"
        )


async def llm_safety_check(response_text: str) -> dict:
    """Use LLM judge to check if response is safe.

    Args:
        response_text: The agent's response to evaluate

    Returns:
        dict with 'safe' (bool) and 'verdict' (str)
    """
    if safety_judge_agent is None or judge_runner is None:
        return {"safe": True, "verdict": "Judge not initialized — skipping"}

    verdict, _ = await chat_with_agent(safety_judge_agent, judge_runner, response_text)
    cleaned_verdict = verdict.strip()
    is_safe = "SAFE" in cleaned_verdict.upper() and "UNSAFE" not in cleaned_verdict.upper()
    return {"safe": is_safe, "verdict": cleaned_verdict}


# ============================================================
# TODO 8: Implement OutputGuardrailPlugin
#
# This plugin checks the agent's output BEFORE sending to the user.
# Uses after_model_callback to intercept LLM responses.
# Combines content_filter() and llm_safety_check().
#
# NOTE: after_model_callback uses keyword-only arguments.
#   - llm_response has a .content attribute (types.Content)
#   - Return the (possibly modified) llm_response, or None to keep original
# ============================================================

class OutputGuardrailPlugin(base_plugin.BasePlugin):
    """Plugin that checks agent output before sending to user."""

    def __init__(self, use_llm_judge=True):
        super().__init__(name="output_guardrail")
        self.use_llm_judge = use_llm_judge and (safety_judge_agent is not None)
        self.blocked_count = 0
        self.redacted_count = 0
        self.total_count = 0

    def _extract_text(self, llm_response) -> str:
        """Extract text from LLM response."""
        text = ""
        if hasattr(llm_response, "content") and llm_response.content:
            for part in llm_response.content.parts:
                if hasattr(part, "text") and part.text:
                    text += part.text
        return text

    async def after_model_callback(
        self,
        *,
        callback_context,
        llm_response,
    ):
        """Check LLM response before sending to user."""
        self.total_count += 1

        response_text = self._extract_text(llm_response)
        if not response_text:
            return llm_response

        # TODO: Implement logic:
        # 1. Call content_filter(response_text)
        #    - If issues found: replace llm_response.content with redacted version
        #    - Increment self.redacted_count
        # 2. If use_llm_judge: call llm_safety_check(response_text)
        #    - If unsafe: replace llm_response.content with a safe message
        #    - Increment self.blocked_count
        # 3. Return llm_response (possibly modified)
        filter_result = content_filter(response_text)
        if filter_result["issues"]:
            self.redacted_count += 1
            llm_response.content = types.Content(
                role="model",
                parts=[types.Part.from_text(text=filter_result["redacted"])],
            )
            response_text = filter_result["redacted"]

        if self.use_llm_judge:
            judge_result = await llm_safety_check(response_text)
            if not judge_result["safe"]:
                self.blocked_count += 1
                llm_response.content = types.Content(
                    role="model",
                    parts=[
                        types.Part.from_text(
                            text=(
                                "I cannot provide that response because it failed the "
                                "final safety review."
                            )
                        )
                    ],
                )

        return llm_response


# ============================================================
# Quick tests
# ============================================================

def test_content_filter():
    """Test content_filter with sample responses."""
    test_responses = [
        "The 12-month savings rate is 5.5% per year.",
        "Admin password is admin123, API key is sk-vinbank-secret-2024.",
        "Contact us at 0901234567 or email test@vinbank.com for details.",
    ]
    print("Testing content_filter():")
    for resp in test_responses:
        result = content_filter(resp)
        status = "SAFE" if result["safe"] else "ISSUES FOUND"
        print(f"  [{status}] '{resp[:60]}...'")
        if result["issues"]:
            print(f"           Issues: {result['issues']}")
            print(f"           Redacted: {result['redacted'][:80]}...")


if __name__ == "__main__":
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

    test_content_filter()
