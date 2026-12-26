import os
import json
from google import genai
from google.genai import types
from pydantic import BaseModel, Field
from typing import Literal
MODEL_NAME = "gemini-3.1-flash-lite"
class RiskAssessment(BaseModel):
    risk_score: int = Field(ge=0, le=100)
    risk_level: Literal["low", "medium", "high"]
    reason: str
SYSTEM_PROMPT = """
You are a risk assessment agent for a
Risk-Based Adaptive TOTP Authentication system.

Analyze the provided login context using these factors:

- Whether the device is previously recognized.
- Whether the IP address has changed.
- Recent failed authentication attempts.
- Time elapsed since the last successful login.
- Whether previous login history exists.

Evaluate the factors individually and collectively.

Do not use fixed numerical weights for the factors.
Determine the overall risk based on the context.

Return:
- risk_score: an integer between 0 and 100.
- risk_level: low, medium, or high.
- reason: a brief explanation of your assessment.

Treat missing information as uncertainty.
Only classify a login as low risk when there is
sufficient evidence to support that assessment.
"""
def assess_risk(risk_context):
    try:
        client = genai.Client(
            api_key=os.environ["GEMINI_API_KEY"],
            http_options=types.HttpOptions(timeout=10000)
        )
        response = client.models.generate_content(
            model=MODEL_NAME,
            contents=json.dumps(risk_context),
            config=types.GenerateContentConfig(
                system_instruction=SYSTEM_PROMPT,
                response_mime_type="application/json",
                response_schema=RiskAssessment,
                temperature=0
            )
        )
        assessment = RiskAssessment.model_validate_json(
            response.text
        )
        return assessment.model_dump()
    except Exception as error:
        print("AI Agent error:", type(error).__name__)
        return {
            "risk_score": None,
            "risk_level": "unknown",
            "reason": "AI risk assessment unavailable."
        }