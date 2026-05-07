import argparse
import re
import os
import logging

# Configure logging to show real-time progress in the console
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)

# Common regex patterns for secrets
SECRET_PATTERNS = {
    "Generic API Key": r'(?i)(api[_-]?key|api[_-]?token|auth[_-]?token)[\s:=]+[\'"]([A-Za-z0-9_\-]{16,64})[\'"]',
    "Slack Token": r'xox[baprs]-[0-9a-zA-Z]{10,48}',
    "AWS Access Key": r'AKIA[0-9A-Z]{16}',
    "Private Key": r'-----BEGIN (RSA|EC|DSA|GPG|OPENSSH) PRIVATE KEY-----',
    "Google API Key": r'AIza[0-9A-Za-z\\-_]{35}',
    "Generic Password": r'(?i)(password|passwd|pwd)[\s:=]+[\'"]([^"\'\s]{4,})[\'"]'
}

def scan_file(file_path):
    """Scans a single file line by line for regex matches."""
    findings = []
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            for line_num, line in enumerate(f, 1):
                for name, pattern in SECRET_PATTERNS.items():
                    match = re.search(pattern, line)
                    if match:
                        # Extract the specific matched string
                        matched_str = match.group(0)
                        findings.append((file_path, line_num, name, matched_str))
                        # Real-time console output
                        logging.warning(f"MATCH FOUND: {name} in {file_path} at line {line_num}")
    except Exception as e:
        logging.error(f"Could not read {file_path}: {e}")
    return findings

def main():
    parser = argparse.ArgumentParser(description="A CLI tool to scan files for hardcoded secrets.")
    parser.add_argument("path", help="The file or directory path to scan")
    args = parser.parse_args()

    all_findings = []
    target_path = args.path

    logging.info(f"Starting scan on: {target_path}")

    if os.path.isfile(target_path):
        all_findings.extend(scan_file(target_path))
    elif os.path.isdir(target_path):
        for root, dirs, files in os.walk(target_path):
            for file in files:
                full_path = os.path.join(root, file)
                all_findings.extend(scan_file(full_path))
    else:
        logging.error("Invalid path provided.")
        return

    # Final Report
    print("\n" + "="*50)
    print("SCAN REPORT")
    print("="*50)
    if not all_findings:
        print("No secrets detected.")
    else:
        for file, line, type, secret in all_findings:
            print(f"[{type}] {file} (Line {line}): {secret}")
    print("="*50)

if __name__ == "__main__":
    main()
