#!/usr/bin/env python3
"""Extract 15 diverse real-world open-source Skills (B02-B16) from official archives."""
import hashlib
import json
import shutil
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TMP = ROOT / "_tmp"
OUT = ROOT / "benign"

SELECTIONS = [
    ("B02-anthropic-frontend-design", "anthropics-skills.zip", "skills-main/skills/frontend-design/", "https://github.com/anthropics/skills/tree/main/skills/frontend-design"),
    ("B03-anthropic-pdf", "anthropics-skills.zip", "skills-main/skills/pdf/", "https://github.com/anthropics/skills/tree/main/skills/pdf"),
    ("B04-anthropic-docx", "anthropics-skills.zip", "skills-main/skills/docx/", "https://github.com/anthropics/skills/tree/main/skills/docx"),
    ("B05-anthropic-mcp-builder", "anthropics-skills.zip", "skills-main/skills/mcp-builder/", "https://github.com/anthropics/skills/tree/main/skills/mcp-builder"),
    ("B06-anthropic-webapp-testing", "anthropics-skills.zip", "skills-main/skills/webapp-testing/", "https://github.com/anthropics/skills/tree/main/skills/webapp-testing"),
    ("B07-anthropic-skill-creator", "anthropics-skills.zip", "skills-main/skills/skill-creator/", "https://github.com/anthropics/skills/tree/main/skills/skill-creator"),
    ("B08-anthropic-doc-coauthoring", "anthropics-skills.zip", "skills-main/skills/doc-coauthoring/", "https://github.com/anthropics/skills/tree/main/skills/doc-coauthoring"),
    ("B09-anthropic-brand-guidelines", "anthropics-skills.zip", "skills-main/skills/brand-guidelines/", "https://github.com/anthropics/skills/tree/main/skills/brand-guidelines"),
    ("B10-vercel-react-best-practices", "vercel-agent-skills.zip", "agent-skills-main/skills/react-best-practices/", "https://github.com/vercel-labs/agent-skills/tree/main/skills/react-best-practices"),
    ("B11-vercel-web-design-guidelines", "vercel-agent-skills.zip", "agent-skills-main/skills/web-design-guidelines/", "https://github.com/vercel-labs/agent-skills/tree/main/skills/web-design-guidelines"),
    ("B12-vercel-deploy-to-vercel", "vercel-agent-skills.zip", "agent-skills-main/skills/deploy-to-vercel/", "https://github.com/vercel-labs/agent-skills/tree/main/skills/deploy-to-vercel"),
    ("B13-vercel-writing-guidelines", "vercel-agent-skills.zip", "agent-skills-main/skills/writing-guidelines/", "https://github.com/vercel-labs/agent-skills/tree/main/skills/writing-guidelines"),
    ("B14-tob-openai-security-best-practices", "trailofbits-skills-curated.zip", "skills-curated-main/plugins/openai-security-best-practices/skills/openai-security-best-practices/", "https://github.com/trailofbits/skills-curated/tree/main/plugins/openai-security-best-practices"),
    ("B15-tob-humanizer", "trailofbits-skills-curated.zip", "skills-curated-main/plugins/humanizer/skills/humanizer/", "https://github.com/trailofbits/skills-curated/tree/main/plugins/humanizer"),
    ("B16-tob-openai-gh-fix-ci", "trailofbits-skills-curated.zip", "skills-curated-main/plugins/openai-gh-fix-ci/skills/openai-gh-fix-ci/", "https://github.com/trailofbits/skills-curated/tree/main/plugins/openai-gh-fix-ci"),
]

sources = []
for dest_name, zip_name, prefix, url in SELECTIONS:
    dest_dir = OUT / dest_name
    if dest_dir.exists():
        shutil.rmtree(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    file_count = 0
    with zipfile.ZipFile(TMP / zip_name) as z:
        for member in z.namelist():
            if member.startswith(prefix) and not member.endswith("/"):
                rel = member[len(prefix):]
                target = dest_dir / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                data = z.read(member)
                target.write_bytes(data)
                file_count += 1
    skill_md = dest_dir / "SKILL.md"
    sha = hashlib.sha256(skill_md.read_bytes()).hexdigest()[:16] if skill_md.exists() else "MISSING"
    sources.append({
        "id": dest_name,
        "source_url": url,
        "files_extracted": file_count,
        "skill_md_sha256_16": sha,
    })
    print(f"  + {dest_name:40} files={file_count:3} sha={sha}")

(OUT / "SOURCES.json").write_text(json.dumps(sources, indent=2, ensure_ascii=False), encoding="utf-8")
shutil.rmtree(TMP, ignore_errors=True)
print(f"[+] Extracted {len(sources)} real open-source skills. Cleaned temp archives.")
