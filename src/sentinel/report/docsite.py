"""Documentation site (phase 7): the repository's Markdown documents, figures,
screenshots and evidence files, rendered for the SOC web application.

The sources ship with every release, so the platform always documents the code
it is running. Rendering is server-side with raw HTML disabled: a document can
only produce the markup markdown-it generates, and every link is resolved here
(document → in-app route, figure → asset endpoint, evidence → download,
other repository path → source on GitHub).
"""

from __future__ import annotations

import html
import posixpath
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from markdown_it import MarkdownIt
from markdown_it.token import Token

WORDS_PER_MINUTE = 220
SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$")
EVIDENCE_SUFFIXES = (".json", ".md", ".nft", ".csv.gz", ".txt")


@dataclass(frozen=True)
class DocEntry:
    id: str
    path: str  # relative to the release root
    category: str
    summary: str = ""  # curated; the first paragraph is used when empty


CATEGORIES: dict[str, str] = {
    "start": "Start here",
    "design": "Design and results",
    "operations": "Operations",
    "decisions": "Architecture decisions",
}

CATALOG: tuple[DocEntry, ...] = (
    DocEntry(
        "overview",
        "README.md",
        "start",
        "What the project is, the state of every phase, how it works in six figures, and where "
        "everything lives in the repository.",
    ),
    DocEntry(
        "final-report",
        "docs/final_report.md",
        "start",
        "The report for the review: objectives, architecture, results of every phase with their "
        "evidence, the 15 scenarios and the limitations.",
    ),
    DocEntry(
        "demo-guide",
        "docs/demo_guide.md",
        "start",
        "A 12–18 minute live demonstration, step by step, using only the platform in the browser.",
    ),
    DocEntry(
        "network-and-controller",
        "docs/network_and_controller.md",
        "design",
        "The source-of-truth configuration, the 7-switch OVS fabric, the OS-Ken controller, VLAN "
        "segmentation and the r1 firewall, with measured failover.",
    ),
    DocEntry(
        "resilience-lab",
        "docs/resilience_lab.md",
        "design",
        "Measured failure campaigns F01–F03: link and core failures, flapping with hysteresis, "
        "loop checks and automatic rollback.",
    ),
    DocEntry(
        "telemetry-and-ids",
        "docs/telemetry_and_ids.md",
        "design",
        "GRE mirrors of both cores, Suricata with ET Open and lab rules, the collector, sensor "
        "health and labelled detection tests.",
    ),
    DocEntry(
        "detection-and-dataset",
        "docs/detection_and_dataset.md",
        "design",
        "The behavioural detector, seeded dataset campaigns, grouped cross-validation and the "
        "once-only holdout evaluation.",
    ),
    DocEntry(
        "incident-response",
        "docs/incident_response.md",
        "design",
        "Alert correlation into incidents, human approval, and OpenFlow mitigations that are "
        "verified on the switch and expire on their own.",
    ),
    DocEntry(
        "aws-deployment",
        "docs/aws_deployment.md",
        "operations",
        "How the platform runs on AWS: architecture, security controls, deployment, operations "
        "and costs.",
    ),
    DocEntry(
        "adr-0001",
        "docs/adr/0001-authenticated-public-access.md",
        "decisions",
        "Why the SOC is reachable publicly behind Cognito single sign-on instead of only on "
        "localhost.",
    ),
    DocEntry(
        "adr-0002",
        "docs/adr/0002-fastapi-react-soc.md",
        "decisions",
        "Why the SOC is a FastAPI + React application instead of Streamlit.",
    ),
)
BY_ID = {d.id: d for d in CATALOG}
BY_PATH = {d.path: d for d in CATALOG}

DIAGRAMS: dict[str, tuple[str, str]] = {
    "01-cloud-infrastructure": (
        "Cloud infrastructure",
        "Cloudflare DNS, the edge proxy, Cognito login and the two private lab servers in AWS "
        "eu-north-1.",
    ),
    "02-sdn-topology": (
        "SDN fabric and segmentation",
        "Seven OVS switches, five VLAN zones with their hosts, the r1 router and its firewall "
        "rules.",
    ),
    "03-detection-response-pipeline": (
        "Detection and response pipeline",
        "From a mirrored packet to a human-approved, verified, self-expiring OpenFlow rule.",
    ),
    "04-incident-lifecycle": (
        "Incident and action lifecycle",
        "Every state of a response request, who owns it, and the incident rules.",
    ),
    "05-deployment-pipeline": (
        "Provisioning and release",
        "Terraform, the versioned release pipeline, rollback and verification.",
    ),
    "06-detection-methodology": (
        "Detection method and results",
        "Development then once-only holdout evaluation; per-class F1 for both detectors.",
    ),
}

SCREENSHOTS: dict[str, str] = {
    "00-login": "Cognito single sign-on",
    "01-overview": "Overview: platform health and modules",
    "02-topology-full": "Topology: live switches, links and paths",
    "03-topology-core-failure": "Core s0 down: traffic rerouted through s6",
    "04-segmentation": "Segmentation: firewall matrix and conformance probes",
    "05-resilience-f02": "Resilience lab: F02 core failure, measured failover",
    "06-resilience-f03-flapping": "Resilience lab: F03 flapping with hysteresis",
    "07-security-events": "Security events: Suricata and detector alerts",
    "08-network-telemetry": "OpenFlow and traffic: flow tables and counters",
    "09-detection-lab": "Detection lab: campaigns, metrics, confusion matrices",
    "10-incident-approval": "Incident response: operator approval",
    "11-incident-rule-verified": "Mitigation rule verified on the switch",
    "12-incident-expired-recovered": "Rule expired, traffic recovered",
    "13-architecture-coverage": "Architecture: 15-scenario coverage",
    "14-documentation": "Documentation: searchable reports, figures and evidence",
}

EVIDENCE: dict[str, str] = {
    "environment_inventory.json": "Phase 0 · cloud environment inventory",
    "r1_ruleset.nft": "Phase 2 · nftables ruleset generated for r1",
    "phase2_conformance.json": "Phase 2 · 16 policy conformance probes",
    "phase3_f01_campaign.json": "Phase 3 · F01 primary uplink down, 3 runs",
    "phase3_f02_campaign.json": "Phase 3 · F02 core switch failure, 3 runs",
    "phase3_f03_campaign.json": "Phase 3 · F03 restoration and bounded flapping",
    "phase4_ids_evidence.json": "Phase 4 · IDS detections and sensor health",
    "phase5_evaluation_development.json": "Phase 5 · development campaign, grouped CV",
    "phase5_evaluation_holdout.json": "Phase 5 · once-only holdout evaluation",
    "phase5_windows_development.csv.gz": "Phase 5 · development feature windows",
    "phase5_windows_holdout.csv.gz": "Phase 5 · holdout feature windows",
    "phase6_incident_response.json": "Phase 6 · incident, approval, verified rule, expiry",
    "scenario_coverage.json": "Phase 7 · 15-scenario coverage (JSON)",
    "scenario_coverage.md": "Phase 7 · 15-scenario coverage (Markdown)",
}


# ------------------------------------------------------------------ slugs
def slugify(text: str) -> str:
    """GitHub-style heading anchor (links written for GitHub keep working)."""
    s = re.sub(r"[^\w\- ]", "", text.strip().lower())
    return s.replace(" ", "-")


def unique(slug: str, seen: dict[str, int]) -> str:
    n = seen.get(slug, 0)
    seen[slug] = n + 1
    return slug if n == 0 else f"{slug}-{n}"


def inline_text(tok: Token) -> str:
    return "".join(c.content for c in (tok.children or []) if c.type in ("text", "code_inline"))


# ------------------------------------------------------------------ site
class DocSite:
    def __init__(self, root: Path, repo_url: str = "", branch: str = "main") -> None:
        self.root = root
        self.repo_url = repo_url.rstrip("/")
        self.branch = branch
        self._md = MarkdownIt("commonmark", {"html": False}).enable(["table", "strikethrough"])
        self._cache: dict[str, tuple[int, dict[str, Any]]] = {}

    # ---- files
    def _file(self, entry: DocEntry) -> Path | None:
        p = self.root / entry.path
        return p if p.is_file() else None

    def available(self) -> list[DocEntry]:
        return [d for d in CATALOG if self._file(d)]

    def asset_dir(self, kind: str) -> Path:
        return self.root / ("docs/diagrams" if kind == "diagrams" else "reports/screenshots")

    def asset(self, kind: str, name: str) -> Path | None:
        if (
            kind not in ("diagrams", "screenshots")
            or not SAFE_NAME.match(name)
            or not name.endswith(".png")
        ):
            return None
        p = self.asset_dir(kind) / name
        return p if p.is_file() else None

    def evidence(self, name: str) -> Path | None:
        if not SAFE_NAME.match(name) or not name.endswith(EVIDENCE_SUFFIXES):
            return None
        p = self.root / "reports" / name
        return p if p.is_file() else None

    # ---- link resolution
    def resolve(self, href: str, base: str) -> tuple[str, bool]:
        """Return (url, external) for a link written in the document at `base`."""
        if re.match(r"^[a-z][a-z0-9+.-]*:", href, re.I):
            ok = href.lower().startswith(("http://", "https://", "mailto:"))
            return (href if ok else "#", ok)
        if href.startswith("#"):
            return href, False
        path, _, frag = href.partition("#")
        target = posixpath.normpath(posixpath.join(posixpath.dirname(base), path))
        return self.route(target, frag)

    def route(self, target: str, frag: str = "") -> tuple[str, bool]:
        target = target.strip("/")
        anchor = f"#{frag}" if frag else ""
        if target in BY_PATH and self._file(BY_PATH[target]):
            return f"/docs/{BY_PATH[target].id}{anchor}", False
        name = posixpath.basename(target)
        if target.startswith("docs/diagrams/") and self.asset("diagrams", name):
            return f"/api/v1/docs/assets/diagrams/{name}", False
        if target.startswith("reports/screenshots/") and self.asset("screenshots", name):
            return f"/api/v1/docs/assets/screenshots/{name}", False
        if target.startswith("reports/") and self.evidence(name):
            return f"/api/v1/docs/evidence/{name}", False
        if target in ("docs/adr", "docs/adr/"):
            return "/docs#decisions", False
        if self.repo_url and not target.startswith(".."):
            kind = "tree" if target.endswith("/") or "." not in name else "blob"
            return f"{self.repo_url}/{kind}/{self.branch}/{target}{anchor}", True
        return "#", False

    def code_ref(self, text: str) -> tuple[str, bool] | None:
        """Inline code naming a shipped document or evidence file becomes a link."""
        t = text.strip()
        if re.fullmatch(r"(docs|reports)/[A-Za-z0-9_./-]+", t) and not t.endswith("/"):
            url, ext = self.route(t)
            if not ext and url != "#":
                return url, ext
        return None

    # ---- rendering
    def document(self, doc_id: str) -> dict[str, Any] | None:
        entry = BY_ID.get(doc_id)
        path = self._file(entry) if entry else None
        if not entry or not path:
            return None
        stamp = path.stat().st_mtime_ns
        hit = self._cache.get(doc_id)
        if hit and hit[0] == stamp:
            return hit[1]
        doc = self._render(entry, path)
        self._cache[doc_id] = (stamp, doc)
        return doc

    def _render(self, entry: DocEntry, path: Path) -> dict[str, Any]:
        source = path.read_text(encoding="utf-8")
        env: dict[str, Any] = {}
        tokens = self._md.parse(source, env)
        seen: dict[str, int] = {}
        headings: list[dict[str, Any]] = []
        title = ""
        summary = ""
        drop: set[int] = set()
        for i, tok in enumerate(tokens):
            if tok.type == "heading_open":
                level = int(tok.tag[1])
                text = inline_text(tokens[i + 1])
                anchor = unique(slugify(text), seen)
                tok.attrSet("id", anchor)
                headings.append({"level": level, "text": text, "anchor": anchor})
                if level == 1 and not title:
                    title = text
                    drop.update({i, i + 1, i + 2})  # shown in the reader's header instead
            elif tok.type == "paragraph_open" and tok.level == 0 and not summary and title:
                para = inline_text(tokens[i + 1]).strip()
                if not para.endswith(":") and not re.match(
                    r"^(Status|Supersedes|Date|Deciders)\b", para
                ):
                    summary = para
            elif tok.type == "inline":
                self._rewrite_inline(tok, entry.path)
            elif tok.type == "fence" and tok.info.strip() == "mermaid":
                tok.info = "text"
        body = self._md.renderer.render(
            [t for i, t in enumerate(tokens) if i not in drop], self._md.options, env
        )
        body = body.replace("<table>", '<div class="doc-table"><table>').replace(
            "</table>", "</table></div>"
        )
        words = len(re.findall(r"\w+", source))
        mtime = datetime.fromtimestamp(path.stat().st_mtime, UTC)
        return {
            "id": entry.id,
            "title": title or posixpath.basename(entry.path),
            "summary": entry.summary or re.sub(r"\s+", " ", summary).strip(),
            "category": entry.category,
            "category_title": CATEGORIES[entry.category],
            "path": entry.path,
            "source_url": f"{self.repo_url}/blob/{self.branch}/{entry.path}"
            if self.repo_url
            else None,
            "words": words,
            "reading_min": max(1, round(words / WORDS_PER_MINUTE)),
            "updated_at": mtime.isoformat(),
            "headings": [h for h in headings if h["level"] in (2, 3)],
            "all_headings": headings,
            "html": body,
            "source": source,
        }

    def _rewrite_inline(self, tok: Token, base: str) -> None:
        out: list[Token] = []
        in_link = 0
        for c in tok.children or []:
            if c.type == "link_open":
                in_link += 1
                url, external = self.resolve(str(c.attrGet("href") or ""), base)
                c.attrSet("href", url)
                if external:
                    c.attrSet("target", "_blank")
                    c.attrSet("rel", "noopener noreferrer")
            elif c.type == "link_close":
                in_link -= 1
            elif c.type == "image":
                url, _ = self.resolve(str(c.attrGet("src") or ""), base)
                c.attrSet("src", url)
                c.attrSet("loading", "lazy")
            elif c.type == "code_inline" and not in_link:
                ref = self.code_ref(c.content)
                if ref:
                    t = Token("html_inline", "", 0)
                    href, code = html.escape(ref[0]), html.escape(c.content)
                    t.content = f'<a class="doc-ref" href="{href}"><code>{code}</code></a>'
                    out.append(t)
                    continue
            out.append(c)
        tok.children = out

    # ---- listings
    def meta(self, doc_id: str) -> dict[str, Any] | None:
        doc = self.document(doc_id)
        if not doc:
            return None
        keys = (
            "id",
            "title",
            "summary",
            "category",
            "category_title",
            "path",
            "source_url",
            "words",
            "reading_min",
            "updated_at",
        )
        return {k: doc[k] for k in keys} | {"sections": len(doc["headings"])}

    def index(self) -> dict[str, Any]:
        docs = [m for d in self.available() if (m := self.meta(d.id))]
        categories = [
            {"id": cid, "title": title, "documents": [d for d in docs if d["category"] == cid]}
            for cid, title in CATEGORIES.items()
        ]
        return {
            "repo_url": self.repo_url or None,
            "categories": [c for c in categories if c["documents"]],
            "diagrams": self._assets("diagrams"),
            "screenshots": self._assets("screenshots"),
            "evidence": self._evidence(),
            "totals": {
                "documents": len(docs),
                "words": sum(d["words"] for d in docs),
                "reading_min": sum(d["reading_min"] for d in docs),
            },
        }

    def _assets(self, kind: str) -> list[dict[str, Any]]:
        folder = self.asset_dir(kind)
        if not folder.is_dir():
            return []
        out = []
        for p in sorted(folder.glob("*.png")):
            stem = p.stem
            if kind == "diagrams":
                title, caption = DIAGRAMS.get(
                    stem, (stem.split("-", 1)[-1].replace("-", " ").capitalize(), "")
                )
            else:
                title, caption = (
                    SCREENSHOTS.get(stem, stem.split("-", 1)[-1].replace("-", " ").capitalize()),
                    "",
                )
            out.append(
                {
                    "name": p.name,
                    "title": title,
                    "caption": caption,
                    "url": f"/api/v1/docs/assets/{kind}/{p.name}",
                    "bytes": p.stat().st_size,
                }
            )
        return out

    def _evidence(self) -> list[dict[str, Any]]:
        folder = self.root / "reports"
        if not folder.is_dir():
            return []
        out = []
        for p in sorted(folder.iterdir()):
            if p.is_file() and self.evidence(p.name):
                st = p.stat()
                out.append(
                    {
                        "name": p.name,
                        "description": EVIDENCE.get(p.name, ""),
                        "bytes": st.st_size,
                        "updated_at": datetime.fromtimestamp(st.st_mtime, UTC).isoformat(),
                        "url": f"/api/v1/docs/evidence/{p.name}",
                    }
                )
        return out

    # ---- search
    def search(self, query: str, limit: int = 40) -> list[dict[str, Any]]:
        """Lines containing every word, exact-phrase matches first, in reading order."""
        phrase = re.sub(r"\s+", " ", query.lower().strip())
        terms = phrase.split()
        if not terms:
            return []
        hits: list[tuple[int, int, dict[str, Any]]] = []
        for entry in self.available():
            doc = self.document(entry.id)
            if not doc:
                continue
            heads = doc["all_headings"]
            h_index = -1
            fence = False
            section = {"text": doc["title"], "anchor": ""}
            hits_here = 0
            for line in doc["source"].splitlines():
                if line.lstrip().startswith(("```", "~~~")):
                    fence = not fence
                if not fence and re.match(r"^#{1,6}\s", line):
                    h_index += 1
                    if h_index < len(heads):
                        section = heads[h_index]
                    hits_here = 0
                low = re.sub(r"[`*_]+", " ", line.lower())
                if not all(t in low for t in terms) or hits_here >= 2:
                    continue
                hits_here += 1
                exact = 0 if phrase in re.sub(r"\s+", " ", low) else 1
                result = {
                    "doc_id": doc["id"],
                    "doc_title": doc["title"],
                    "section": section["text"],
                    "anchor": section["anchor"],
                    "snippet": snippet(line, terms[0]),
                }
                hits.append((exact, len(hits), result))
        hits.sort(key=lambda h: (h[0], h[1]))
        return [h[2] for h in hits[:limit]]


def snippet(line: str, term: str, width: int = 180) -> str:
    plain = re.sub(r"[`*]+", "", line)
    plain = re.sub(r"[>#|]+", " ", plain)
    plain = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", plain)
    plain = re.sub(r"\s+", " ", plain).strip()
    i = plain.lower().find(term)
    start = max(0, i - width // 3) if i >= 0 else 0
    out = plain[start : start + width]
    return ("…" if start > 0 else "") + out + ("…" if start + width < len(plain) else "")
