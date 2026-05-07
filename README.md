# Module-8-Final-Project-Secret-Scanner

A Python tool designed to identify hardcoded secrets (API keys, private keys, etc.) within source code and configuration files.

## How it Works
The tool utilizes **Regular Expressions (Regex)** to identify patterns that match known secret formats:
- **Entropy & Length**: Looks for long alphanumeric strings assigned to variables like `api_key`.
- **Headers**: Identifies specific start-strings like `-----BEGIN PRIVATE KEY-----`.
- **Signatures**: Matches unique prefixes like `AKIA` for AWS or `xoxb` for Slack.

## Usage
1. Ensure Python 3.x is installed.
2. Run the script via terminal, providing a file or folder path:
   ```bash
   python secret_scanner.py ./my_project_folder
   ```

## Detection Logic
The script iterates through every line of the target files. For every line, it runs a suite of regex tests. If a match occurs, it logs the event immediately and stores the location (filename and line number) for a final summary report.
