"""
Lab 11 — Helper Utilities
"""
async def chat_with_agent(agent, runner, user_message: str, session_id=None):
    """Send a message to the agent and get the response."""
    final_response = await runner.chat(user_message)
    return final_response, None
