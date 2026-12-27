
from pydantic import field_validator
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from app.repository.scanner import (
    resolve_repository,
    scan_repository,
)
from app.tools.filesystem import read_file
from app.tools.code_search import search_code
from app.services.llm_service import test_llm_connection
from starlette.concurrency import run_in_threadpool
from app.agent.investigation import investigate_issue



app = FastAPI(
    title="codingAssistant API",
    description="Local AI Coding Agent",
    version="0.2.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class RepositoryRequest(BaseModel):
    path: str = Field(min_length=1)


class FileReadRequest(BaseModel):
    repo_path: str
    file_path: str


class CodeSearchRequest(BaseModel):
    repo_path: str
    query: str = Field(min_length=1)
    max_results: int = Field(default=100, ge=1, le=200)



class IssueInvestigationRequest(BaseModel):
    repo_paths: dict[str, str]

    title: str = Field(min_length=3)
    description: str = Field(min_length=5)

    affected_route: str = ""
    reproduction_steps: str = ""
    expected_behavior: str = ""
    actual_behavior: str = ""
    additional_context: str = ""

    @field_validator("repo_paths")
    @classmethod
    def validate_repositories(cls, value):
        required = {"frontend", "backend"}

        if set(value.keys()) != required:
            raise ValueError(
                "Provide exactly two repositories: frontend and backend"
            )

        return value




@app.get("/api/health")
def health():
    return {
        "status": "ok",
        "service": "codingAssistant-api",
    }


@app.post("/api/repositories/validate")
def validate_repository(payload: RepositoryRequest):
    try:
        root = resolve_repository(payload.path)

        return {
            "valid": True,
            "path": str(root),
            "has_git": (root / ".git").exists(),
        }

    except FileNotFoundError:
        raise HTTPException(404, "Directory does not exist")

    except ValueError as error:
        raise HTTPException(400, str(error))


@app.post("/api/repositories/scan")
def scan(payload: RepositoryRequest):
    try:
        return scan_repository(payload.path)

    except FileNotFoundError:
        raise HTTPException(404, "Repository does not exist")

    except ValueError as error:
        raise HTTPException(400, str(error))


@app.post("/api/repositories/read")
def read_repository_file(payload: FileReadRequest):
    try:
        return read_file(
            payload.repo_path,
            payload.file_path,
        )

    except FileNotFoundError:
        raise HTTPException(404, "File does not exist")

    except ValueError as error:
        raise HTTPException(400, str(error))


@app.post("/api/repositories/search")
def search_repository(payload: CodeSearchRequest):
    try:
        return search_code(
            payload.repo_path,
            payload.query,
            payload.max_results,
        )

    except FileNotFoundError:
        raise HTTPException(404, "Repository does not exist")

    except ValueError as error:
        raise HTTPException(400, str(error))

@app.get("/api/ai/test")
def test_ai():
    try:
        return test_llm_connection()

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"Gemini connection failed: {str(error)}"
        )



@app.post("/api/agent/investigate")
async def investigate(payload: IssueInvestigationRequest):
    try:
        result = await run_in_threadpool(
            investigate_issue,
            payload.repo_paths,
            payload.model_dump(
                exclude={"repo_paths"}
            ),
        )

        return result

    except FileNotFoundError:
        raise HTTPException(
            status_code=404,
            detail="One or more repositories do not exist",
        )

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error),
        )

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"Agent investigation failed: {str(error)}",
        )

