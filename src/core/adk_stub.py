"""
Stub for ADK and GenAI types so we can mock the behavior seamlessly using OpenAI.
"""

class Part:
    def __init__(self, text):
        self.text = text
    
    @classmethod
    def from_text(cls, text):
        return cls(text)

class Content:
    def __init__(self, role, parts):
        self.role = role
        self.parts = parts

class InvocationContext:
    def __init__(self, user_id):
        self.user_id = user_id

class BasePlugin:
    def __init__(self, name):
        self.name = name

    async def on_user_message_callback(self, *, invocation_context, user_message):
        return None

    async def after_model_callback(self, *, callback_context, llm_response):
        return llm_response

class LlmResponseStub:
    def __init__(self, text):
        self.content = Content(role="model", parts=[Part.from_text(text)])
