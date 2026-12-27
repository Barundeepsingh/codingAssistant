
from pathlib import Path

MAX_FILE_SIZE = 1024 * 1024  # 1 MB


def resolve_file(repo_path: str, file_path: str) -> Path:
    root = Path(repo_path).expanduser().resolve(strict=True)

    if not root.is_dir():
        raise ValueError("Invalid repository directory")

    requested = Path(file_path)

    if requested.is_absolute():
        raise ValueError("Use a repository-relative file path")

    resolved = (root / requested).resolve(strict=True)

    try:
        resolved.relative_to(root)
    except ValueError:
        raise ValueError(
            "File access outside repository is not allowed"
        )

    if not resolved.is_file():
        raise ValueError("Requested path is not a file")

    return resolved


def read_file(repo_path: str, file_path: str) -> dict:
    target = resolve_file(repo_path, file_path)

    if target.stat().st_size > MAX_FILE_SIZE:
        raise ValueError("File exceeds the 1 MB read limit")

    content = target.read_text(
        encoding="utf-8",
        errors="replace"
    )

    return {
        "path": file_path,
        "content": content,
        "size": target.stat().st_size,
    }
