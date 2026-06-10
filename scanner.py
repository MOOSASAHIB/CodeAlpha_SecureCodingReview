import os
import re
import sys
import json
from datetime import datetime

# Define Security Rules database
RULES = {
    "SEC-001": {
        "name": "Hardcoded Secrets & Credentials",
        "severity": "CRITICAL",
        "cwe": "CWE-798",
        "description": "Sensitive credentials such as API keys, database passwords, or private encryption keys were detected hardcoded directly in the source file. This poses a major leakage risk if the code is uploaded to repository systems.",
        "remediation_diff": (
            "- API_KEY = \"ca_live_8fa093d7c2b5e9f8a4e3b1c0\"\n"
            "+ import os\n"
            "+ API_KEY = os.environ.get(\"API_KEY\")"
        )
    },
    "SEC-002": {
        "name": "SQL Injection vulnerability",
        "severity": "HIGH",
        "cwe": "CWE-89",
        "description": "Database query structured using raw string concatenation or interpolation. Attackers can manipulate inputs to execute arbitrary SQL commands, revealing or modifying sensitive database tables.",
        "remediation_diff": (
            "- query = \"SELECT * FROM accounts WHERE username = '%s'\" % username\n"
            "+ query = \"SELECT * FROM accounts WHERE username = ?\"\n"
            "+ cursor.execute(query, (username,))"
        )
    },
    "SEC-003": {
        "name": "OS Command Injection",
        "severity": "HIGH",
        "cwe": "CWE-78",
        "description": "Executing system shell commands with concatenated unsanitized inputs. Attackers can inject shell control characters (like semicolon or pipes) to execute unauthorized server processes.",
        "remediation_diff": (
            "- cmd = \"ping -c 1 \" + host\n"
            "- os.system(cmd)\n"
            "+ import subprocess\n"
            "+ subprocess.run([\"ping\", \"-c\", \"1\", host], shell=False)"
        )
    },
    "SEC-004": {
        "name": "Unsafe Deserialization",
        "severity": "CRITICAL",
        "cwe": "CWE-502",
        "description": "Using insecure deserialization functions (like pickle.loads or marshal.loads) on untrusted client payloads. This allows attackers to inject payload byte streams executing remote shellcodes during object rebuilding.",
        "remediation_diff": (
            "- session_data = pickle.loads(session_bytes)\n"
            "+ import json\n"
            "+ session_data = json.loads(session_bytes)"
        )
    },
    "SEC-005": {
        "name": "Weak Cryptographic Hashing",
        "severity": "MEDIUM",
        "cwe": "CWE-328",
        "description": "Using outdated cryptographic hashing functions (MD5 or SHA-1). These algorithms have proven collision vulnerabilities and can be computed instantly via precomputed rainbow tables.",
        "remediation_diff": (
            "- hasher = hashlib.md5()\n"
            "+ import hashlib\n"
            "+ hasher = hashlib.sha256()"
        )
    },
    "SEC-006": {
        "name": "Unsafe HTML String Formatting (XSS)",
        "severity": "MEDIUM",
        "cwe": "CWE-79",
        "description": "Unescaped user input formatted directly inside HTML markup wrappers. If rendered on a client browser, it leads to Stored or Reflected Cross-Site Scripting (XSS), compromising user sessions.",
        "remediation_diff": (
            "- html = f\"<h1>Welcome, {user_input}!</h1>\"\n"
            "+ from html import escape\n"
            "+ html = f\"<h1>Welcome, {escape(user_input)}!</h1>\""
        )
    }
}

class StaticAnalyzer:
    def __init__(self):
        self.findings = []
        self.files_scanned = 0
        
        # Regex Compile rules
        self.rules_compiled = {
            "SEC-001": re.compile(r"(?i)\b(api_key|password|jwt_secret|db_pass|client_secret|aws_key|token)\s*=\s*['\"][a-zA-Z0-9_\-\.\!\@\#\$\%\^\&\*\(\)\+]{10,}['\"]"),
            "SEC-002": re.compile(r"\bexecute(_many)?\b.*(f['\"]|format\(|%\s*\(|%\s*[a-zA-Z0-9_]+|['\"]\s*\+\s*[a-zA-Z0-9_])"),
            "SEC-003": re.compile(r"\b(system|popen|run|call|check_output)\b.*(shell\s*=\s*True|system\().*(f['\"]|format\(|\+\s*[a-zA-Z0-9_]|\bcmd\b)"),
            "SEC-004": re.compile(r"\b(pickle|marshal|shelve)\.loads?\b"),
            "SEC-005": re.compile(r"\bhashlib\.(md5|sha1)\b"),
            "SEC-006": re.compile(r"(f['\"]|['\"]\s*\+\s*).*(<html>|<body>|<div>|<h1>|<script>)")
        }

    def scan_file(self, filepath):
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                lines = f.readlines()
            
            self.files_scanned += 1
            filename = os.path.basename(filepath)
            
            for line_idx, line in enumerate(lines):
                clean_line = line.strip()
                # Skip comments
                if clean_line.startswith("#") or clean_line.startswith("//"):
                    continue
                
                # Check each compile pattern
                for rule_id, pattern in self.rules_compiled.items():
                    if pattern.search(clean_line):
                        rule_meta = RULES[rule_id]
                        self.findings.append({
                            "file": filepath,
                            "filename": filename,
                            "line": line_idx + 1,
                            "code": clean_line,
                            "rule_id": rule_id,
                            "name": rule_meta["name"],
                            "severity": rule_meta["severity"],
                            "cwe": rule_meta["cwe"],
                            "description": rule_meta["description"],
                            "remediation_diff": rule_meta["remediation_diff"]
                        })
        except Exception as e:
            print(f"Error scanning file {filepath}: {e}")

    def scan_path(self, target_path):
        if os.path.isfile(target_path):
            self.scan_file(target_path)
        elif os.path.isdir(target_path):
            for root, _, files in os.walk(target_path):
                for file in files:
                    # Target common program scripts
                    if file.endswith(('.py', '.js', '.ts', '.html', '.php', '.sql')):
                        # Skip virtual environments and nodes
                        if any(x in root for x in ['venv', '.venv', 'node_modules', '.git']):
                            continue
                        self.scan_file(os.path.join(root, file))
        else:
            print(f"Target path {target_path} not found.")

    def compile_stats(self):
        stats = {
            "total_files": self.files_scanned,
            "total_vulns": len(self.findings),
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
            "grade": "A"
        }
        
        for f in self.findings:
            sev = f["severity"]
            stats[sev] = stats.get(sev, 0) + 1
            
        # Calculate grade
        score = 100
        score -= (stats["CRITICAL"] * 25)
        score -= (stats["HIGH"] * 15)
        score -= (stats["MEDIUM"] * 8)
        score -= (stats["LOW"] * 3)
        
        score = max(0, score)
        if score >= 90: stats["grade"] = "A"
        elif score >= 75: stats["grade"] = "B"
        elif score >= 60: stats["grade"] = "C"
        elif score >= 40: stats["grade"] = "D"
        else: stats["grade"] = "F"
        
        stats["score"] = score
        return stats

def generate_report(analyzer, output_report_path="security_report.html"):
    stats = analyzer.compile_stats()
    
    # Load HTML template
    template_path = os.path.join(os.path.dirname(__file__), "report_template.html")
    if not os.path.exists(template_path):
        print("Error: report_template.html not found.")
        sys.exit(1)
        
    with open(template_path, 'r', encoding='utf-8') as f:
        template = f.read()
        
    # Inject JSON data into template
    dashboard_data = {
        "stats": stats,
        "findings": analyzer.findings,
        "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }
    
    # Simple replace
    rendered = template.replace("/*{{DATA_PLACEHOLDER}}*/", f"const SCAN_REPORT_DATA = {json.dumps(dashboard_data)};")
    
    with open(output_report_path, 'w', encoding='utf-8') as f:
        f.write(rendered)
        
    print("-------------------------------------------------------------")
    print(f"      SCAN COMPLETED: {stats['total_vulns']} issues found across {stats['total_files']} files.")
    print(f"      Overall Repository Security Grade: [{stats['grade']}]")
    print(f"      Report dashboard generated successfully: {output_report_path}")
    print("-------------------------------------------------------------")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python scanner.py <path_to_file_or_dir> [output_report_path]")
        sys.exit(1)
        
    target = sys.argv[1]
    output_path = sys.argv[2] if len(sys.argv) > 2 else "security_report.html"
    
    analyzer = StaticAnalyzer()
    analyzer.scan_path(target)
    generate_report(analyzer, output_path)
