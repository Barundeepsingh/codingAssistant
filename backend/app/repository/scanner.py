
import json
import os
from collections import Counter
from pathlib import Path


IGNORED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    "node_modules",
    "dist",
    "build",
    ".next",
    ".nuxt",
    ".angular",
    "coverage",
    ".pytest_cache",
    ".mypy_cache",
    ".idea",
    ".vscode",
    ".cache",
    "vendor",
    "target",
    "out",
    ".rovodev",
    ".smarttomcat",
}

IGNORED_FILES = {
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "npm-shrinkwrap.json",
    "composer.lock",
    "poetry.lock",
    "pipfile.lock",
}

LANGUAGES = {
    ".py": "Python",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".java": "Java",
    ".go": "Go",
    ".rs": "Rust",
    ".cpp": "C++",
    ".c": "C",
    ".cs": "C#",
    ".php": "PHP",
    ".rb": "Ruby",
    ".swift": "Swift",
    ".kt": "Kotlin",
    ".html": "HTML",
    ".htm": "HTML",
    ".css": "CSS",
    ".scss": "SCSS",
    ".sass": "SCSS",
    ".sql": "SQL",
    ".sh": "Shell",
    ".json": "JSON",
    ".yaml": "YAML",
    ".yml": "YAML",
    ".md": "Markdown",
    ".xml": "XML",
    ".properties": "Properties",
    ".gradle": "Gradle",
    ".toml": "TOML",
    ".ini": "INI",
    ".cfg": "Configuration",
}

IMPORTANT_FILES = {
    "package.json",
    "pyproject.toml",
    "requirements.txt",
    "Pipfile",
    "setup.py",
    "setup.cfg",
    "Dockerfile",
    "docker-compose.yml",
    "Cargo.toml",
    "go.mod",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "tsconfig.json",
    "vite.config.ts",
    "vite.config.js",
    "next.config.js",
    "next.config.ts",
    "manage.py",
    "Makefile",
}

SOURCE_EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx",
    ".java", ".go", ".rs", ".cpp", ".c",
    ".cs", ".php", ".rb", ".swift", ".kt",
    ".html", ".htm", ".css", ".scss", ".sass",
    ".sql", ".properties", ".xml", ".gradle",
}

CONFIG_EXTENSIONS = {
    ".json", ".yaml", ".yml", ".toml",
    ".ini", ".cfg",
}

GENERATED_SUFFIXES = (
    ".min.js",
    ".min.css",
    ".map",
)

def is_ignored_directory(directory: str) -> bool:
    return (
        directory in IGNORED_DIRS
        or directory.startswith(".")
    )

def resolve_repository(path: str) -> Path:
    candidate = Path(path).expanduser()

    if not candidate.is_absolute():
        raise ValueError("Repository path must be absolute")

    resolved = candidate.resolve(strict=True)

    if not resolved.is_dir():
        raise ValueError("Repository path is not a directory")

    return resolved


def is_ignored_file(filename: str) -> bool:
    name = filename.lower()

    if name in IGNORED_FILES:
        return True

    if name.endswith(GENERATED_SUFFIXES):
        return True

    if name.endswith(".pyc"):
        return True

    return False


def detect_frameworks(root: Path) -> list[str]:
    frameworks = set()

    package_dependencies = {}

    python_dependency_files = []
    java_dependency_files = []

    for current_root, directories, filenames in os.walk(
        root,
        followlinks=False,
    ):
        directories[:] = sorted(
            directory
            for directory in directories
            if not is_ignored_directory(directory)
            and not (Path(current_root) / directory).is_symlink()
        )

        for filename in filenames:
            if filename == "package.json":
                package_file = Path(current_root) / filename

                try:
                    package = json.loads(
                        package_file.read_text(encoding="utf-8")
                    )

                    package_dependencies.update(
                        package.get("dependencies", {})
                    )

                    package_dependencies.update(
                        package.get("devDependencies", {})
                    )

                except (json.JSONDecodeError, OSError):
                    continue

            elif filename in {
                "pyproject.toml",
                "requirements.txt",
                "Pipfile",
            }:
                python_dependency_files.append(
                    Path(current_root) / filename
                )

            elif filename == "pom.xml":
                java_dependency_files.append(
                    Path(current_root) / filename
                )

    known_node = {
        "react": "React",
        "next": "Next.js",
        "vue": "Vue",
        "nuxt": "Nuxt",
        "@angular/core": "Angular",
        "svelte": "Svelte",
        "express": "Express",
        "fastify": "Fastify",
        "@nestjs/core": "NestJS",
        "vite": "Vite",
    }

    for dependency, framework in known_node.items():
        if dependency in package_dependencies:
            frameworks.add(framework)

    known_python = {
        "fastapi": "FastAPI",
        "django": "Django",
        "flask": "Flask",
        "langgraph": "LangGraph",
        "pytest": "Pytest",
        "sqlalchemy": "SQLAlchemy",
    }

    for file in python_dependency_files:
        try:
            content = file.read_text(
                encoding="utf-8",
                errors="ignore",
            ).lower()

            for dependency, framework in known_python.items():
                if dependency in content:
                    frameworks.add(framework)

        except OSError:
            continue

    for file in java_dependency_files:
        try:
            content = file.read_text(
                encoding="utf-8",
                errors="ignore",
            ).lower()

            if "spring-boot" in content:
                frameworks.add("Spring Boot")

            if "spring-web" in content:
                frameworks.add("Spring")

        except OSError:
            continue

    return sorted(frameworks)


def file_priority(file_path: str) -> int:
    path = Path(file_path)
    name = path.name.lower()
    extension = path.suffix.lower()
    path_lower = file_path.lower()

    score = 0

    # Actual application source gets highest priority.
    if extension in SOURCE_EXTENSIONS:
        score += 100

    elif extension in CONFIG_EXTENSIONS:
        score += 30

    elif extension == ".md":
        score += 10

    else:
        score -= 20

    # Resource and application configuration files.
    if extension in {".properties", ".xml", ".sql"}:
        score += 25

    # Build and dependency manifests are useful,
    # but should not outrank application source.
    if name in IMPORTANT_FILES:
        score += 20

    # Tests can be useful for understanding behavior,
    # but application code should be investigated first.
    if any(part in path_lower for part in (
        "/test/",
        "/tests/",
        "/__tests__/",
        "/spec/",
    )):
        score -= 15

    # Avoid generated or migration noise when possible.
    if any(part in path_lower for part in (
        "/generated/",
        "/generated-sources/",
        "/generated-resources/",
    )):
        score -= 40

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

    if any(part.lower() in resource_directories for part in path.parts):
        score += 25

    if any(marker in name for marker in (
            "message",
            "label",
            "translation",
            "locale",
            "resource",
    )):
        score += 15

    return score


def scan_repository(path: str, max_files: int = 5000) -> dict:
    root = resolve_repository(path)

    if max_files < 1:
        raise ValueError("max_files must be greater than zero")

    candidates = []
    language_counts = Counter()
    important_files = []

    total_files = 0

    for current_root, directories, filenames in os.walk(
        root,
        followlinks=False,
    ):
        directories[:] = sorted(
            directory
            for directory in directories
            if not is_ignored_directory(directory)
            and not (Path(current_root) / directory).is_symlink()
        )

        for filename in sorted(filenames):
            file_path = Path(current_root) / filename

            if file_path.is_symlink():
                continue

            if is_ignored_file(filename):
                continue

            try:
                relative_path = file_path.relative_to(root)
            except ValueError:
                continue

            relative_string = relative_path.as_posix()
            extension = file_path.suffix.lower()
            language = LANGUAGES.get(extension, "Other")

            total_files += 1
            language_counts[language] += 1

            if filename in IMPORTANT_FILES:
                important_files.append(relative_string)

            candidates.append({
                "path": relative_string,
                "name": filename,
                "extension": extension,
                "language": language,
                "_priority": file_priority(relative_string),
            })

    # Rank first, limit afterward.
    candidates.sort(
        key=lambda item: (
            -item["_priority"],
            item["path"],
        )
    )

    selected_files = candidates[:max_files]

    # Keep the public inventory clean.
    for item in selected_files:
        item.pop("_priority", None)

    frameworks = detect_frameworks(root)

    return {
        "repository": str(root),
        "total_files": total_files,
        "scanned_files": len(selected_files),
        "skipped_files": max(0, total_files - len(selected_files)),
        "languages": dict(language_counts.most_common()),
        "frameworks": frameworks,
        "important_files": sorted(important_files),
        "files": selected_files,
    }
