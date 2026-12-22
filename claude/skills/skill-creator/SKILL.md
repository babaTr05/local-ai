---
name: skill-creator
description: Create a new reusable Claude Code skill under ~/.claude/skills/<name>/SKILL.md. Use when the user asks to create, add, or save a new skill or workflow.
---

# Skill Creator

When the user asks to add a new skill:
1. Choose a short kebab-case name (e.g., `sql-tuning`, `docker-helper`).
2. Create `%USERPROFILE%\.claude\skills\<name>\SKILL.md` with valid YAML frontmatter:
   ```yaml
   ---
   name: <name>
   description: One clear sentence describing what the skill does and when to trigger it.
   ---
   ```
3. Write concise, step-by-step instructions (under 100 lines) with clear completion criteria.
4. Inform the user of the file path and how to trigger it.
