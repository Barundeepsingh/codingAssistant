
import os
from pathlib import Path

from dotenv import load_dotenv
from langchain_groq import ChatGroq

load_dotenv(Path(__file__).resolve().parents[2] / ".env")


def get_llm():
    provider = os.getenv("LLM_PROVIDER", "groq").lower()

    if provider == "groq":
        api_key = os.getenv("GROQ_API_KEY")

        if not api_key:
            raise ValueError("GROQ_API_KEY is missing")

        model = os.getenv(
            "GROQ_MODEL",
            "openai/gpt-oss-120b"
        )

        return ChatGroq(
            model=model,
            api_key=api_key,
            temperature=0,
            max_tokens=2400,
            max_retries=2,
        )

    raise ValueError(
        f"Unsupported LLM provider: {provider}"
    )


def test_llm_connection():
    llm = get_llm()

    response = llm.invoke(
        "Reply with exactly: Groq connection successful"
    )

    return {
        "provider": "Groq",
        "model": os.getenv(
            "GROQ_MODEL",
            "openai/gpt-oss-120b"
        ),
        "response": response.content,
        "connected": True,
    }
