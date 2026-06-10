# Project 3: Secure Coding Review Scanner

A Static Application Security Testing (SAST) command-line scanner written in Python that checks source code files for common vulnerabilities (OWASP Top 10) and compiles findings into a detailed interactive HTML review console.

## Scan Rules Coverage

The scanner parses script files (Python, JS, HTML, PHP, SQL) checking against these rules:
- **SEC-001: Hardcoded Secrets**: Identifies strings matching high-entropy credentials, token structures, or sensitive DB variables.
- **SEC-002: SQL Injection (SQLi)**: Detects raw database execute calls formatting parameters using string injection instead of parameter binds.
- **SEC-003: Command Injection**: Flags shell execution functions (`os.system`, `subprocess.run` with `shell=True`) formatting raw variables.
- **SEC-004: Unsafe Deserialization**: Warns against loading untrusted bytes using vulnerable serializers (`pickle.loads`, `marshal.loads`).
- **SEC-005: Weak Cryptography**: Flags obsolete hash algorithms (`MD5`, `SHA-1`) which are highly susceptible to collision attacks.
- **SEC-006: Unescaped HTML Rendering (XSS)**: Flags raw user variables formatted straight into HTML segments.

## Getting Started

### Running the Scan

The scanner accepts a target path (file or folder) and an optional output HTML report path:

```bash
python scanner.py <target_path> [output_report_path]
```

### Try it with the Demo Script

To audit the included vulnerable script and generate a report named `security_report.html` in your current directory:

```bash
python scanner.py vulnerable_demo.py
```

Open the newly created `security_report.html` in any browser to inspect the interactive dashboard, view line highlights, and study secure coding diff fixes.
