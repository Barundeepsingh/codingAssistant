
import json
import math
import os
import shutil
import subprocess
from pathlib import Path

from app.repository.scanner import IGNORED_DIRS, resolve_repository


MAX_FILE_SIZE = 1024 * 1024
MAX_MATCHES_PER_FILE = 30
MAX_CANDIDATE_MATCHES = 4000
SEARCH_TIMEOUT_SECONDS = 20

SOURCE_EXTENSIONS = {
    ".ts", ".tsx", ".js", ".jsx",
    ".java", ".py", ".go", ".rs",
    ".cs", ".php", ".rb", ".kt",
    ".sql", ".html", ".xml",
}

RESOURCE_EXTENSIONS = {
    ".properties", ".yaml", ".yml",
    ".json", ".toml", ".ini", ".cfg",
    ".conf", ".config", ".xml",
}

STYLE_EXTENSIONS = {
    ".scss", ".sass", ".css",
}

IGNORED_FILE_NAMES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "composer.lock",
    "poetry.lock",
    "pipfile.lock",
}


def search_code(
    repo_path: str,
    query: str,
    max_results: int = 100,
) -> dict:
    root = resolve_repository(repo_path)

    if not isinstance(query, str) or not query.strip():
        raise ValueError("Code search query cannot be empty")

    query = query.strip()
    max_results = max(1, min(int(max_results), 200))

    # Collect more candidates than we intend to return.
    # This gives ranking a chance to find relevant files that
    # occur later in repository traversal order.
    candidate_limit = min(
        MAX_CANDIDATE_MATCHES,
        max(200, max_results * 20),
    )

    rg = shutil.which("rg")

    if rg:
        result = search_with_ripgrep(
            root,
            query,
            max_results,
            candidate_limit,
            rg,
        )

        if result is not None:
            return result

    return search_with_python(
        root,
        query,
        max_results,
        candidate_limit,
    )


def normalize_path(file_path):
    return str(file_path).replace("\\", "/")


def is_ignored_path(file_path):
    normalized = normalize_path(file_path)

    parts = [
        part.lower()
        for part in normalized.split("/")
        if part not in {"", ".", ".."}
    ]

    ignored_dirs = {directory.lower() for directory in IGNORED_DIRS}

    return any(
        part in ignored_dirs or part.startswith(".")
        for part in parts
    )


def is_ignored_file(file_path):
    return Path(file_path).name.lower() in IGNORED_FILE_NAMES


def is_searchable_file(file_path):
    path = Path(file_path)

    if is_ignored_path(file_path):
        return False

    if is_ignored_file(file_path):
        return False

    try:
        if path.is_symlink():
            return False

        if not path.is_file():
            return False

        if path.stat().st_size > MAX_FILE_SIZE:
            return False

    except OSError:
        return False

    return True


def file_relevance_score(file_path):
    """
    Rank files by general implementation relevance.

    This deliberately does not contain issue-specific filenames,
    screen names, modules, or business terms.
    """
    normalized = normalize_path(file_path).lower()
    path = Path(normalized)

    name = path.name
    extension = path.suffix

    score = 0

    if extension in RESOURCE_EXTENSIONS:
        score += 30
    elif extension in SOURCE_EXTENSIONS:
        score += 25
    elif extension in STYLE_EXTENSIONS:
        score += 10
    else:
        score -= 10

    resource_directories = {
        "resource",
        "resources",
        "locale",
        "locales",
        "i18n",
        "l10n",
        "messages",
        "translations",
        "config",
        "configuration",
    }

    if any(part in resource_directories for part in path.parts):
        score += 25

    # Generic names often indicate application configuration
    # or shared resource definitions.
    resource_name_markers = (
        "message",
        "label",
        "translation",
        "locale",
        "resource",
        "config",
        "constant",
        "setting",
    )

    if any(marker in name for marker in resource_name_markers):
        score += 12

    test_markers = {
        "test",
        "tests",
        "e2e",
        "__tests__",
        "fixtures",
        "mocks",
    }

    if any(part in test_markers for part in path.parts):
        score -= 15

    if any(
        marker in name
        for marker in (".spec.", ".test.", "mock", "fixture")
    ):
        score -= 10

    generated_markers = (
        "generated",
        "min.",
        ".min.",
        "bundle",
        "coverage",
    )

    if any(marker in normalized for marker in generated_markers):
        score -= 40

    if is_ignored_file(file_path):
        score -= 100

    return score


def match_relevance_score(match):
    file_path = match["file"]
    content = match.get("content", "")

    score = file_relevance_score(file_path)

    # Prefer useful implementation context over incidental mentions.
    context_markers = (
        "translate",
        "translation",
        "message",
        "label",
        "msg_key",
        "msgkey",
        "system_labels",
        "properties",
        "repository",
        "service",
        "controller",
        "endpoint",
        "api",
        "import",
        "export",
    )

    lower_content = content.lower()

    for marker in context_markers:
        if marker in lower_content:
            score += 2

    # Slightly prefer concise source lines over generated or
    # exceptionally long data lines.
    if len(content) > 500:
        score -= 5

    return score


def rank_matches(matches, max_results):
    """
    Rank candidates while preventing a single file from consuming
    the entire result list.
    """
    ranked = sorted(
        matches,
        key=lambda match: (
            -match_relevance_score(match),
            match["file"].lower(),
            match["line"],
        ),
    )

    selected = []
    per_file_count = {}

    # Permit multiple matches from one file, but make sure other
    # relevant files get a chance to appear first.
    per_file_limit = max(
        5,
        min(20, math.ceil(max_results / 2)),
    )

    for match in ranked:
        file_path = match["file"]
        count = per_file_count.get(file_path, 0)

        if count >= per_file_limit:
            continue

        selected.append(match)
        per_file_count[file_path] = count + 1

        if len(selected) >= max_results:
            break

    return selected


def build_result(
    query,
    candidates,
    max_results,
    engine,
    candidate_limit,
):
    selected = rank_matches(candidates, max_results)

    return {
        "query": query,
        # This is the number of candidates actually collected,
        # not a guaranteed repository-wide total.
        "total_matches": len(candidates),
        "candidate_matches": len(candidates),
        "returned_matches": len(selected),
        "results_truncated": len(candidates) >= candidate_limit,
        "matches": selected,
        "engine": engine,
    }


def search_with_ripgrep(
    root,
    query,
    max_results,
    candidate_limit,
    rg,
):
    command = [
        rg,
        "--json",
        "--fixed-strings",
        "--max-count", str(MAX_MATCHES_PER_FILE),
        "--max-filesize", str(MAX_FILE_SIZE),
        "--max-columns", "500",
        "--max-columns-preview",
    ]

    for directory in IGNORED_DIRS:
        command.extend([
            "--glob",
            f"!**/{directory}/**",
        ])

    # Keep hidden files and directories excluded, matching the
    # Python fallback behavior.
    command.extend([
        "--glob", "!**/.*",
        "--glob", "!**/.*/**",
    ])

    command.extend(["--", query, "."])

    try:
        result = subprocess.run(
            command,
            cwd=root,
            capture_output=True,
            text=True,
            timeout=SEARCH_TIMEOUT_SECONDS,
            check=False,
        )

    except subprocess.TimeoutExpired:
        raise ValueError("Code search timed out")

    except OSError as error:
        # If ripgrep cannot be executed, use the Python fallback.
        if error.errno is not None:
            return None
        raise

    if result.returncode not in (0, 1):
        raise ValueError(
            result.stderr.strip() or "Code search failed"
        )

    candidates = []
    per_file_count = {}

    for line in result.stdout.splitlines():
        try:
            item = json.loads(line)

            if item.get("type") != "match":
                continue

            data = item["data"]

            file_path = data["path"]["text"]
            file_path = normalize_path(file_path)

            if not is_searchable_file(Path(root) / file_path):
                continue

            count = per_file_count.get(file_path, 0)

            if count >= MAX_MATCHES_PER_FILE:
                continue

            candidates.append({
                "file": file_path,
                "line": data["line_number"],
                "content": data["lines"]["text"].rstrip(),
            })

            per_file_count[file_path] = count + 1

            if len(candidates) >= candidate_limit:
                break

        except (json.JSONDecodeError, KeyError, TypeError):
            continue

    return build_result(
        query,
        candidates,
        max_results,
        "ripgrep",
        candidate_limit,
    )


def search_with_python(
    root,
    query,
    max_results,
    candidate_limit,
):
    root = Path(root)
    candidates = []
    per_file_count = {}

    for current_root, directories, filenames in os.walk(root):
        directories[:] = sorted(
            directory
            for directory in directories
            if directory not in IGNORED_DIRS
            and not directory.startswith(".")
        )

        for filename in sorted(filenames):
            if filename.startswith("."):
                continue

            path = Path(current_root) / filename

            if not is_searchable_file(path):
                continue

            relative_path = normalize_path(
                path.relative_to(root)
            )

            try:
                with path.open(
                    "r",
                    encoding="utf-8",
                    errors="replace",
                ) as file:
                    # Avoid treating binary content as source text.
                    sample = file.read(8192)

                    if "\x00" in sample:
                        continue

                    file.seek(0)

                    for line_number, line in enumerate(
                        file,
                        start=1,
                    ):
                        if query not in line:
                            continue

                        count = per_file_count.get(
                            relative_path,
                            0,
                        )

                        if count >= MAX_MATCHES_PER_FILE:
                            break

                        candidates.append({
                            "file": relative_path,
                            "line": line_number,
                            "content": line.rstrip(),
                        })

                        per_file_count[relative_path] = count + 1

                        if len(candidates) >= candidate_limit:
                            return build_result(
                                query,
                                candidates,
                                max_results,
                                "python",
                                candidate_limit,
                            )

            except (OSError, UnicodeError):
                continue

    return build_result(
        query,
        candidates,
        max_results,
        "python",
        candidate_limit,
    )
