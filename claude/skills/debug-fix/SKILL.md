---
name: debug-fix
description: Systematically diagnose and fix bugs or runtime errors. Use when debugging stack traces, failing tests, or broken scripts.
---

# Debug & Fix Skill

Follow this disciplined workflow:
1. **Reproduce & Read:** Read the exact error message, stack trace, and the failing code section.
2. **Root Cause First:** Identify the actual root cause before editing—do not apply blind guesses.
3. **Minimal Fix:** Apply the smallest clean change that fixes the root cause without breaking callers.
4. **Verify:** Re-run the failing command/test and confirm the error is gone. Report the root cause and fix in 3–5 lines.
