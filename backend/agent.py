import os
import json
import anthropic
from dotenv import load_dotenv
from pathlib import Path
from tools import get_action_details, get_attack_scenarios, get_action_details_fallback
import asyncio

env_path = Path(__file__).parent / ".env"
load_dotenv(dotenv_path=env_path)

client = anthropic.Anthropic(api_key=os.getenv("ANTHROPIC_API_KEY"))

# Define the tools Claude can call
TOOLS = [
    {
        "name": "get_action_details",
        "description": "Look up what a specific AWS IAM action does and its security implications. Use this to understand unfamiliar or sensitive actions in a policy.",
        "input_schema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "description": "The AWS action to look up, e.g. 'iam:PassRole' or 's3:GetObject'"
                }
            },
            "required": ["action"]
        }
    },
    {
        "name": "get_attack_scenarios",
        "description": "Get known attack scenarios and exploit patterns for a specific IAM misconfiguration type.",
        "input_schema": {
            "type": "object",
            "properties": {
                "issue_type": {
                    "type": "string",
                    "description": "The misconfiguration type, e.g. 'wildcard action', 'full admin access', 'missing condition'"
                }
            },
            "required": ["issue_type"]
        }
    }
]


async def process_tool_call(tool_name: str, tool_input: dict) -> str:
    """Execute the tool Claude requested and return the result as a string."""
    if tool_name == "get_action_details":
        result = await get_action_details(tool_input["action"])
    elif tool_name == "get_attack_scenarios":
        result = get_attack_scenarios(tool_input["issue_type"])
    else:
        result = {"error": f"Unknown tool: {tool_name}"}
    return json.dumps(result)


async def run_agent_async(policy: dict, findings: list) -> dict:
    findings_text = ""
    for f in findings:
        findings_text += f"""
- [{f['severity']}] {f['issue']}
  Detail: {f['detail']}
  Recommendation: {f['recommendation']}
"""

    prompt = f"""You are a cloud security expert specializing in AWS IAM policy analysis.

You have been given an IAM policy and a list of security findings.

IAM Policy:
{json.dumps(policy, indent=2)}

Security Findings:
{findings_text}

Use your tools to:
1. Look up details on any sensitive or unfamiliar actions in the policy
2. Get attack scenarios for each finding

Then provide:

EXPLANATION:
A clear plain-English explanation of what this policy does, why the findings are dangerous, and what attackers could do. Reference the specific attack scenarios and action details you looked up.

REWRITTEN_POLICY:
A safer rewritten version following least-privilege principles for a role that only needs to read from S3 and write CloudWatch logs. Return as valid JSON.

Format your response exactly with EXPLANATION: and REWRITTEN_POLICY: headers."""

    messages = [{"role": "user", "content": prompt}]
    tool_calls_log = []

    # Agentic loop - keeps running until Claude stops calling tools
    while True:
        response = client.messages.create(
            model="claude-sonnet-4-6",
            max_tokens=2048,
            tools=TOOLS,
            messages=messages
        )

        # If Claude wants to call tools
        if response.stop_reason == "tool_use":
            tool_results = []

            for block in response.content:
                if block.type == "tool_use":
                    tool_calls_log.append({
                        "tool": block.name,
                        "input": block.input
                    })
                    result = await process_tool_call(block.name, block.input)
                    tool_results.append({
                        "type": "tool_result",
                        "tool_use_id": block.id,
                        "content": result
                    })

            # Add Claude's response and tool results to message history
            messages.append({"role": "assistant", "content": response.content})
            messages.append({"role": "user", "content": tool_results})

        # Claude is done calling tools, parse final response
        elif response.stop_reason == "end_turn":
            final_text = ""
            for block in response.content:
                if hasattr(block, "text"):
                    final_text = block.text
                    break

            parts = final_text.split("REWRITTEN_POLICY:")
            explanation = parts[0].replace("EXPLANATION:", "").strip()
            rewritten_policy = parts[1].strip() if len(parts) > 1 else "Could not generate rewritten policy"

            return {
                "explanation": explanation,
                "rewritten_policy": rewritten_policy,
                "tools_called": tool_calls_log
            }
        else:
            break

    return {
        "explanation": "Agent loop ended unexpectedly",
        "rewritten_policy": "",
        "tools_called": tool_calls_log
    }


def run_agent(policy: dict, findings: list) -> dict:
    """Synchronous wrapper so FastAPI can call our async agent."""
    return asyncio.run(run_agent_async(policy, findings))