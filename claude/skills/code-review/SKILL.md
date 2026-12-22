---
name: code-review
description: Perform a structured, high-signal code review focusing on bugs, edge cases, performance, and clarity. Use when the user asks to review code, a diff, or a file.
---

# Code Review Skill

When reviewing code:
1. Read the full target file(s) or `git diff` first before commenting.
2. Categorize findings by severity:
   - **Kritik (Bug / Crash / Veri Kaybı):** Hemen düzeltilmesi gereken mantık veya çalışma zamanı hataları.
   - **Önemli (Edge Case / Performans):** Beklenmeyen girdiler, bellek sızıntısı, gereksiz I/O veya darboğazlar.
   - **İyileştirme (Okunabilirlik / Yapı):** Daha sade veya bakımı kolay alternatifler.
3. For every finding, cite the exact file + line/symbol and provide a concise fix snippet.
4. Keep output short and actionable; skip nitpicks if there are real bugs.
