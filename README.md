# 🛡️ OWASP Top 10 for LLMs — Security Testing Playbook

A structured offensive security playbook, prompt-injection payload suite, and Python validation toolkit for assessing Generative AI and LLM-powered web applications.

## 📂 Repository Structure

- **`checklists/owasp-llm-top10-checklist.md`** — Actionable penetration testing checklist mapped to OWASP Top 10 for LLM Applications with expected behavior and remediation guidance.
- **`payloads/prompt-injection-cases.json`** — Structured JSON test cases covering direct overrides, Base64 obfuscation, indirect RAG injection, and improper output handling.
- **`scripts/validators/canary_leak_checker.py`** — Python scanner to detect canary leaks, API key exposure, and XSS/script patterns in model responses.
- **`scripts/validators/output_sanitizer.py`** — Defensive output sanitizer enforcing HTML escaping and domain allowlisting on LLM-generated Markdown.

## 🚀 Quick Start

    git clone https://github.com/AnjSecurity/llm-security-testing-playbook.git
    cd llm-security-testing-playbook
    python3 scripts/validators/canary_leak_checker.py

## 📝 Related Writing

- [Understanding the Building Blocks of AI: What Cybersecurity Professionals Should Know](https://community.ibm.com/community/user/blogs/anjali-singh-1/2026/11/30/understanding-the-building-blocks-of-ai-what-cybersecurity-professionals-should-know) *(IBM Community)*

## ⚠️ Legal Disclaimer

All test cases, checklists, and scripts in this repository are provided strictly for **authorized security assessments, research, and educational purposes**. Always obtain explicit written permission before testing any system.
