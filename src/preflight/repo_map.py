"""Functional repo mapper: AST/structural extraction, file grouping, and route discovery."""

from __future__ import annotations

import ast
import json
import re
from collections import Counter
from pathlib import Path

from preflight.models import (
    DependencyInfo,
    FileGroup,
    FileSummary,
    ProductionSignals,
    RepoMap,
    RouteInfo,
)

EXT_TO_LANG = {
    ".py": "Python",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".go": "Go",
    ".rs": "Rust",
    ".java": "Java",
    ".rb": "Ruby",
    ".php": "PHP",
    ".sql": "SQL",
    ".sh": "Shell",
    ".yml": "YAML",
    ".yaml": "YAML",
    ".json": "JSON",
    ".toml": "TOML",
    ".md": "Markdown",
    ".html": "HTML",
    ".css": "CSS",
    ".scss": "CSS",
}

ENTRY_FILENAMES = {
    "main.py",
    "app.py",
    "server.py",
    "wsgi.py",
    "asgi.py",
    "manage.py",
    "server.js",
    "server.ts",
    "app.js",
    "app.ts",
    "index.js",
    "index.ts",
}

JS_ROUTE_RE = re.compile(
    r"""\b(?:app|router|fastify)\.(get|post|put|patch|delete|all)\s*\(\s*['"`]([^'"`]+)['"`]""",
    re.IGNORECASE,
)
JS_NEXT_EXPORT_RE = re.compile(
    r"""export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b"""
)
JS_IMPORT_RE = re.compile(
    r"""(?:import\s+.*?\s+from\s+['"]([^'"]+)['"]|require\(\s*['"]([^'"]+)['"]\s*\))"""
)
JS_SYMBOL_RE = re.compile(
    r"""(?:export\s+(?:default\s+)?(?:async\s+)?(?:function|class|const)\s+([A-Za-z_][A-Za-z0-9_]*)|^(?:async\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*))""",
    re.MULTILINE,
)
ENV_JS_RE = re.compile(r"""process\.env\.([A-Z0-9_]+)""")
ENV_PY_RE = re.compile(r"""os\.(?:environ(?:\.get)?|getenv)\(\s*['"]([A-Z0-9_]+)['"]""")
AUTH_KEYWORDS = ("auth", "login", "jwt", "token", "oauth", "session", "password", "permission", "rbac", "verify_token", "get_current_user")


def detect_language(path: Path) -> str:
    if path.name == "Dockerfile" or path.name.startswith("Dockerfile."):
        return "Dockerfile"
    if path.name.startswith(".env"):
        return "Env"
    return EXT_TO_LANG.get(path.suffix.lower(), "Other")


def _extract_python_details(rel_path: str, text: str) -> tuple[list[str], list[str], list[RouteInfo], list[str]]:
    imports: list[str] = []
    symbols: list[str] = []
    routes: list[RouteInfo] = []
    env_vars = sorted(set(ENV_PY_RE.findall(text)))

    try:
        tree = ast.parse(text)
    except SyntaxError:
        return imports, symbols, routes, env_vars

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.append(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.append(node.module.split(".")[0])
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if isinstance(node, ast.ClassDef):
                symbols.append(f"class {node.name}")
            else:
                symbols.append(f"def {node.name}")
                # Check FastAPI / Flask route decorators
                for dec in node.decorator_list:
                    route = _parse_python_route_decorator(dec, rel_path, node.lineno, node.name, node)
                    if route:
                        routes.append(route)

    return sorted(set(imports)), symbols[:25], routes, env_vars


def _parse_python_route_decorator(
    dec: ast.expr,
    rel_path: str,
    lineno: int,
    func_name: str,
    func_node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> RouteInfo | None:
    if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
        return None
    method = dec.func.attr.lower()
    if method not in {"get", "post", "put", "patch", "delete", "route", "api_route"}:
        return None
    if not dec.args or not isinstance(dec.args[0], ast.Constant) or not isinstance(dec.args[0].value, str):
        return None
    route_path = dec.args[0].value
    http_method = "GET" if method in {"route", "api_route"} else method.upper()

    # Check if handler references auth dependencies/decorators
    func_dump = ast.dump(func_node).lower()
    auth_hint = any(kw in func_dump for kw in AUTH_KEYWORDS)
    return RouteInfo(
        method=http_method,
        path=route_path,
        file=rel_path,
        line=lineno,
        handler=func_name,
        auth_hint=auth_hint,
    )


def _extract_js_details(rel_path: str, text: str) -> tuple[list[str], list[str], list[RouteInfo], list[str]]:
    imports = sorted(
        {m[0] or m[1] for m in JS_IMPORT_RE.findall(text) if (m[0] or m[1])}
    )
    symbols = [
        m[0] or m[1] for m in JS_SYMBOL_RE.findall(text) if (m[0] or m[1])
    ][:25]
    env_vars = sorted(set(ENV_JS_RE.findall(text)))

    routes: list[RouteInfo] = []
    for m in JS_ROUTE_RE.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        snippet = text[m.start(): m.start() + 300].lower()
        routes.append(
            RouteInfo(
                method=m.group(1).upper(),
                path=m.group(2),
                file=rel_path,
                line=line,
                auth_hint=any(kw in snippet for kw in AUTH_KEYWORDS),
            )
        )

    # Next.js App Router API routes: app/api/.../route.ts(js)
    if re.search(r"(^|/)app/api/.+/route\.[jt]sx?$", rel_path):
        api_path = "/" + re.sub(r"^.*?app/", "", rel_path)
        api_path = re.sub(r"/route\.[jt]sx?$", "", api_path)
        for m in JS_NEXT_EXPORT_RE.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            routes.append(
                RouteInfo(
                    method=m.group(1).upper(),
                    path=api_path,
                    file=rel_path,
                    line=line,
                    handler=m.group(1),
                    auth_hint=any(kw in text.lower() for kw in AUTH_KEYWORDS),
                )
            )

    return imports, symbols, routes, env_vars


def classify_file_group(
    rel_path: str,
    language: str,
    imports: list[str],
    symbols: list[str],
    routes: list[RouteInfo],
) -> FileGroup:
    lower = rel_path.lower()
    joined = " ".join(imports + symbols).lower()

    if language == "Markdown" or lower.startswith("docs/") or lower.endswith((".txt", ".rst")):
        return FileGroup.DOCS
    if "test" in lower.split("/") or Path(lower).name.startswith("test_") or ".test." in lower or ".spec." in lower:
        return FileGroup.TESTS
    if (
        language in {"Dockerfile", "YAML", "TOML", "Env", "Shell"}
        or Path(lower).name in {"package.json", "pyproject.toml", "requirements.txt", "docker-compose.yml", "docker-compose.yaml"}
        or ".github/workflows" in lower
        or any(k in lower for k in ("config", "settings", "infra", "deploy", "k8s", "terraform"))
    ):
        return FileGroup.CONFIG_INFRA
    if any(k in lower for k in ("auth", "login", "oauth", "jwt", "session", "permission", "security")):
        return FileGroup.AUTH
    if routes or any(k in lower for k in ("route", "router", "endpoint", "controller", "api/")):
        return FileGroup.API_ROUTES
    if any(k in lower for k in ("model", "schema", "db", "database", "migration", "prisma", "repository", "sql")) or any(
        imp in {"sqlalchemy", "pymongo", "psycopg", "psycopg2", "sqlite3", "prisma", "mongoose", "drizzle-orm"}
        for imp in imports
    ):
        return FileGroup.DATABASE
    if any(k in lower for k in ("worker", "queue", "celery", "cron", "job", "task")):
        return FileGroup.BACKGROUND_JOBS
    if lower.endswith((".tsx", ".jsx", ".html", ".css", ".scss")) or any(
        k in lower for k in ("components/", "pages/", "views/", "frontend/", "public/")
    ) or "react" in joined:
        return FileGroup.FRONTEND_UI
    if language in {"Python", "JavaScript", "TypeScript", "Go", "Rust", "Java", "Ruby", "PHP"}:
        return FileGroup.CORE_LOGIC
    return FileGroup.OTHER


def _summarize_file(fs: FileSummary) -> str:
    parts: list[str] = [f"{fs.language} ({fs.lines} lines)"]
    if fs.routes:
        route_str = ", ".join(f"{r.method} {r.path}" for r in fs.routes[:4])
        parts.append(f"exposes {route_str}")
    elif fs.symbols:
        parts.append("defines " + ", ".join(fs.symbols[:4]))
    elif fs.imports:
        parts.append("uses " + ", ".join(fs.imports[:4]))
    if fs.env_vars:
        parts.append(f"reads env: {', '.join(fs.env_vars[:4])}")
    return "; ".join(parts)


def parse_dependencies(root: Path, files: list[Path]) -> list[DependencyInfo]:
    deps: list[DependencyInfo] = []
    for f in files:
        rel = f.relative_to(root).as_posix()
        name = f.name
        try:
            text = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        if name == "requirements.txt" or name.startswith("requirements-"):
            for raw in text.splitlines():
                line = raw.split("#", 1)[0].strip()
                if not line or line.startswith(("-", "--")):
                    continue
                m = re.match(r"^([A-Za-z0-9_.-]+)\s*(.*)$", line)
                if m:
                    pkg, spec = m.group(1), m.group(2).strip()
                    deps.append(
                        DependencyInfo(
                            name=pkg,
                            spec=spec,
                            pinned="==" in spec,
                            ecosystem="python",
                            source_file=rel,
                        )
                    )
        elif name == "pyproject.toml":
            # Parse dependencies = [...] lightly without assuming tomllib structure complexity
            in_deps = False
            for raw in text.splitlines():
                stripped = raw.strip()
                if re.match(r"^dependencies\s*=\s*\[", stripped):
                    in_deps = True
                if in_deps:
                    for quoted in re.findall(r"""['"]([^'"]+)['"]""", stripped):
                        m = re.match(r"^([A-Za-z0-9_.-]+)\s*(.*)$", quoted)
                        if m:
                            spec = m.group(2).strip()
                            deps.append(
                                DependencyInfo(
                                    name=m.group(1),
                                    spec=spec,
                                    pinned=any(op in spec for op in ("==", ">=", "~=")),
                                    ecosystem="python",
                                    source_file=rel,
                                )
                            )
                    if "]" in stripped:
                        in_deps = False
        elif name == "package.json":
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                continue
            for section in ("dependencies", "devDependencies"):
                block = data.get(section)
                if isinstance(block, dict):
                    for pkg, spec in block.items():
                        spec_s = str(spec)
                        deps.append(
                            DependencyInfo(
                                name=pkg,
                                spec=spec_s,
                                pinned=spec_s not in {"*", "latest", ""} and not spec_s.startswith("http"),
                                ecosystem="node",
                                source_file=rel,
                            )
                        )
    return deps


def detect_frameworks(
    deps: list[DependencyInfo],
    all_imports: set[str],
    rel_paths: list[str],
) -> list[str]:
    names = {d.name.lower() for d in deps} | {i.lower() for i in all_imports}
    frameworks: list[str] = []
    checks = [
        ("FastAPI", "fastapi" in names),
        ("Flask", "flask" in names),
        ("Django", "django" in names or any(p.endswith("manage.py") for p in rel_paths)),
        ("Express", "express" in names),
        ("Next.js", "next" in names or any("next.config" in p for p in rel_paths)),
        ("React", "react" in names),
        ("Vue", "vue" in names),
        ("SQLAlchemy", "sqlalchemy" in names),
        ("Prisma", "prisma" in names or any(p.endswith("schema.prisma") for p in rel_paths)),
        ("Tailwind CSS", "tailwindcss" in names),
    ]
    for label, matched in checks:
        if matched:
            frameworks.append(label)
    return frameworks


def build_architecture_overview(repo_map: RepoMap) -> str:
    lines = [
        "# Functional Architecture Overview",
        "",
        f"- **Files Analyzed:** {repo_map.total_files} ({repo_map.total_lines:,} lines)",
        f"- **Languages:** {', '.join(f'{k} ({v})' for k, v in repo_map.languages.items()) or 'Unknown'}",
        f"- **Detected Frameworks:** {', '.join(repo_map.frameworks) or 'None detected'}",
        f"- **Entry Points:** {', '.join(f'`{e}`' for e in repo_map.entry_points) or 'None detected'}",
        "",
        "## Production Readiness Signals",
        f"- Dockerfile: {'Yes' if repo_map.production_signals.has_dockerfile else 'Missing'}",
        f"- `.env.example`: {'Yes' if repo_map.production_signals.has_env_example else 'Missing'}",
        f"- `.gitignore`: {'Yes' if repo_map.production_signals.has_gitignore else 'Missing'}",
        f"- CI Pipeline: {'Yes' if repo_map.production_signals.has_ci else 'Missing'}",
        f"- Tests: {'Yes' if repo_map.production_signals.has_tests else 'Missing'}",
        f"- Health Endpoint: {'Yes' if repo_map.production_signals.has_health_endpoint else 'Missing'}",
        "",
        "## Functional File Groups",
        "",
    ]

    group_titles = {
        FileGroup.AUTH.value: "Authentication & Access Control",
        FileGroup.API_ROUTES.value: "API Routes & Endpoints",
        FileGroup.DATABASE.value: "Database & Models",
        FileGroup.CONFIG_INFRA.value: "Configuration & Infrastructure",
        FileGroup.BACKGROUND_JOBS.value: "Background Jobs & Workers",
        FileGroup.FRONTEND_UI.value: "Frontend & UI",
        FileGroup.CORE_LOGIC.value: "Core Business Logic",
        FileGroup.TESTS.value: "Tests",
        FileGroup.DOCS.value: "Documentation",
        FileGroup.OTHER.value: "Other Files",
    }

    for key, title in group_titles.items():
        items = repo_map.groups.get(key, [])
        if not items:
            continue
        lines.append(f"### {title} ({len(items)} files)")
        for fs in items[:30]:
            lines.append(f"- `{fs.path}` — {fs.summary}")
        if len(items) > 30:
            lines.append(f"- ...and {len(items) - 30} more files")
        lines.append("")

    if repo_map.discovered_routes:
        lines.append(f"## Discovered HTTP Endpoints ({len(repo_map.discovered_routes)})")
        lines.append("")
        lines.append("| Method | Path | Handler | Auth Detected | Location |")
        lines.append("| :--- | :--- | :--- | :--- | :--- |")
        for r in repo_map.discovered_routes[:50]:
            auth_str = "Yes" if r.auth_hint else "Unverified"
            lines.append(f"| `{r.method}` | `{r.path}` | `{r.handler or '-'}` | {auth_str} | `{r.file}:{r.line}` |")
        lines.append("")

    return "\n".join(lines)


def build_repo_map(root: Path, files: list[Path], all_rel_paths: list[str], skipped_files: int = 0) -> RepoMap:
    lang_counter: Counter[str] = Counter()
    total_lines = 0
    groups: dict[str, list[FileSummary]] = {}
    all_imports: set[str] = set()
    all_routes: list[RouteInfo] = []
    entry_points: list[str] = []

    for f in files:
        rel = f.relative_to(root).as_posix()
        lang = detect_language(f)
        lang_counter[lang] += 1

        try:
            text = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        line_count = text.count("\n") + 1
        total_lines += line_count

        imports: list[str] = []
        symbols: list[str] = []
        routes: list[RouteInfo] = []
        env_vars: list[str] = []

        if lang == "Python":
            imports, symbols, routes, env_vars = _extract_python_details(rel, text)
        elif lang in {"JavaScript", "TypeScript"}:
            imports, symbols, routes, env_vars = _extract_js_details(rel, text)

        all_imports.update(imports)
        all_routes.extend(routes)

        if f.name in ENTRY_FILENAMES or (f.name == "package.json"):
            if f.name == "package.json":
                try:
                    pkg = json.loads(text)
                    if pkg.get("main"):
                        entry_points.append(f"package.json -> {pkg['main']}")
                except json.JSONDecodeError:
                    pass
            else:
                entry_points.append(rel)

        group = classify_file_group(rel, lang, imports, symbols, routes)
        fs = FileSummary(
            path=rel,
            language=lang,
            group=group,
            lines=line_count,
            imports=imports,
            symbols=symbols,
            routes=routes,
            env_vars=env_vars,
        )
        fs.summary = _summarize_file(fs)
        groups.setdefault(group.value, []).append(fs)

    deps = parse_dependencies(root, files)
    frameworks = detect_frameworks(deps, all_imports, all_rel_paths)

    lower_paths = {p.lower() for p in all_rel_paths}
    basenames = {Path(p).name.lower() for p in all_rel_paths}
    committed_envs = [
        p for p in all_rel_paths
        if Path(p).name == ".env" or (Path(p).name.startswith(".env.") and "example" not in p.lower() and "sample" not in p.lower() and "template" not in p.lower())
    ]

    has_health = any(
        r.path.lower() in {"/health", "/healthz", "/ready", "/readyz", "/api/health"}
        for r in all_routes
    )

    signals = ProductionSignals(
        has_dockerfile=any(b == "dockerfile" or b.startswith("dockerfile.") for b in basenames),
        has_env_example=any(b in {".env.example", ".env.sample", ".env.template", "env.example"} for b in basenames),
        has_gitignore=".gitignore" in basenames,
        has_ci=any(p.startswith(".github/workflows/") or p in {".gitlab-ci.yml", ".circleci/config.yml"} for p in lower_paths),
        has_tests=bool(groups.get(FileGroup.TESTS.value)),
        has_health_endpoint=has_health,
        has_readme=any(b.startswith("readme") for b in basenames),
        committed_env_files=committed_envs,
    )

    repo_map = RepoMap(
        total_files=len(files),
        total_lines=total_lines,
        skipped_files=skipped_files,
        languages=dict(lang_counter.most_common()),
        frameworks=frameworks,
        entry_points=sorted(set(entry_points)),
        dependencies=deps,
        production_signals=signals,
        groups=groups,
        discovered_routes=all_routes,
    )
    repo_map.architecture_overview = build_architecture_overview(repo_map)
    return repo_map
