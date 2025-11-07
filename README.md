# Git Secret Scanner

An LLM-powered tool that scans the last N commits of a Git repository for secrets and sensitive data by analyzing diffs and commit messages.

## Features

- **Multi-layered Detection**: Combines regex patterns, entropy analysis, and LLM-based analysis
- **Comprehensive Scanning**: Analyzes both commit diffs and commit messages
- **Flexible Input**: Works with local repositories or Git URLs
- **Detailed Reports**: Generates JSON reports with commit hash, file path, line numbers, finding types, and confidence levels

## Installation

1. Clone or download this repository:
```bash
cd scanner
```

2. Install dependencies:
```bash
pip install -r requirements.txt
```

3. (Optional) Set up OpenAI API key for LLM analysis:
```bash
export OPENAI_API_KEY="your-api-key-here"
```

Or you can pass it via the `--api-key` flag.

## Usage

### Basic Usage

Scan a local repository:
```bash
python scan.py --repo /path/to/repo --n 10 --out report.json
```

Scan a remote repository:
```bash
python scan.py --repo https://github.com/user/repo.git --n 20 --out report.json
```

### Command-Line Options

- `--repo` (required): Path to Git repository or Git repository URL
- `--n` (default: 10): Number of recent commits to scan
- `--out` (default: report.json): Output JSON report file path
- `--api-key`: OpenAI API key (or set `OPENAI_API_KEY` env var)
- `--model` (default: gpt-4o-mini): OpenAI model to use
- `--no-llm`: Disable LLM analysis, use only heuristics (regex + entropy)

### Example

```bash
# Scan last 15 commits of a local repository
python scan.py --repo ~/my-project --n 15 --out security-report.json

# Scan with custom model
python scan.py --repo ~/my-project --n 10 --model gpt-4 --out report.json

# Scan without LLM (heuristics only)
python scan.py --repo ~/my-project --n 10 --no-llm --out report.json
```

## Report Format

The output JSON report contains:

```json
{
  "repository": "/path/to/repo",
  "commits_scanned": 10,
  "total_findings": 5,
  "findings": [
    {
      "type": "api_key",
      "matched_text": "api_key: sk_live_1234567890abcdef",
      "secret_value": "sk_live_1234567890abcdef",
      "line": 42,
      "offset": 1234,
      "snippet": "... context around the finding ...",
      "confidence": "high",
      "method": "regex",
      "rationale": "Matched api_key pattern",
      "commit_hash": "abc123def456...",
      "file_path": "config.py",
      "context_type": "diff"
    }
  ]
}
```

### Finding Fields

- `type`: Category of secret (e.g., "api_key", "password", "token", "private_key", "high_entropy_string")
- `matched_text`: The text that matched (truncated for safety)
- `secret_value`: The detected secret value (truncated)
- `line`: Line number where the finding was detected
- `offset`: Character offset in the file
- `snippet`: Context snippet around the finding
- `confidence`: "high", "medium", or "low"
- `method`: Detection method ("regex", "entropy", or "llm")
- `rationale`: Brief explanation of why this was flagged
- `commit_hash`: Commit hash where the finding was detected
- `file_path`: File path (if applicable)
- `context_type`: "diff" or "commit_message"

## Detection Methods

1. **Regex Patterns**: Matches common secret patterns (API keys, passwords, tokens, AWS keys, private keys, etc.)
2. **Entropy Analysis**: Detects high-entropy strings that are likely random/secret
3. **LLM Analysis**: Uses OpenAI models for context-aware detection that can identify secrets in various formats

## Limitations

- Remote repository cloning is temporary and may take time for large repositories
- LLM analysis requires an OpenAI API key and incurs API costs
- Some false positives are possible; always review findings manually
- Very large diffs may be truncated for LLM analysis

## License

This tool is provided as-is for security scanning purposes. Use responsibly and ensure you have permission to scan repositories.

