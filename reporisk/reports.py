import html
import json
from pathlib import Path
from urllib.parse import urlsplit
from jinja2 import Environment, FileSystemLoader, select_autoescape

ASSETS = Path(__file__).parent

def safe_url(value):
    try:
        if any(ord(c) <= 32 for c in str(value)):
            return ""
        p = urlsplit(str(value))
        return str(value) if p.scheme in {"https", "http"} and p.hostname and not p.username and not p.password else ""
    except ValueError:
        return ""

def template_env():
    env = Environment(loader=FileSystemLoader(ASSETS / "templates"), autoescape=select_autoescape(["html"]))
    env.filters["safe_url"] = safe_url
    return env

def render_export(report, format):
    if format == "json":
        return json.dumps(report, ensure_ascii=False, indent=2)
    if format == "html":
        return template_env().get_template("report.html").render(report=report, css=(ASSETS / "static/style.css").read_text(encoding="utf-8"))
    if format != "markdown":
        raise ValueError("Choose html, json or markdown")
    def text(v):
        s = html.escape(str(v), quote=False)
        for c in "\\`*_{}[]()#|":
            s = s.replace(c, "\\" + c)
        return s
    lines = ["# RepoRisk investigation report", "", f"Repository: {text(report.get('repository', ''))}", f"Commit: {text(report.get('commit', 'unresolved'))}", f"Status: {text(report['status'])}", f"Scan date: {text(report.get('created_at', ''))}", f"Scanner: {text(report.get('scanner_version', 'not run'))}", "", "Dependency matches do not prove deployment exploitability. AI-generated briefs require review against published evidence.", ""]
    for w in report.get("warnings", []):
        lines.append("- Coverage warning: " + text(w))
    for f in report.get("findings", []):
        lines += ["", f"## {text(f['package'])} — {text(f['version'])} ({text(f['severity'])})", f"Ecosystem: {text(f['ecosystem'])}", "Files: " + text(", ".join(f["sources"])), "Published fixed versions (compatibility untested): " + text(", ".join(f["fixed_versions"]) or "not published"), ""]
        for a in f["advisories"]:
            lines += [f"### {text(a['id'])}", text(a.get("summary", "")), text(a.get("details", "")), ""]
            for ref in a.get("references", []):
                if url := safe_url(ref.get("url", "")):
                    lines.append(f"- Source: <{url.replace('>', '%3E').replace('<', '%3C')}>")
        if brief := f.get("brief"):
            lines += ["", "### AI-generated investigation brief — review required", text(brief["explanation"]["text"]), "Evidence: " + text(", ".join(brief["explanation"]["evidence_ids"]))]
            for group in ["impact", "prerequisites", "remediation"]:
                lines += ["", "#### " + group.title()]
                lines += ["- " + text(c["text"]) + " [Evidence: " + text(", ".join(c["evidence_ids"])) + "]" for c in brief[group]]
            lines += ["", "#### Suggested application-review questions"]
            lines += ["- " + text(q) for q in brief["review_questions"]]
        else:
            lines.append("AI brief: " + text(f.get("brief_status", "pending")))
    lines += ["", "## Provenance", ""]
    for f in report.get("files", []):
        lines.append(f"- {text(f['path'])}: SHA-256 {text(f['sha256'])}")
    return "\n".join(lines) + "\n"
