#!/usr/bin/env python3
"""
LLM-powered Git repository secret scanner.
Scans the last N commits for secrets and sensitive data.
"""

import argparse
import json
import sys
from pathlib import Path
from typing import List, Dict, Any

from scanner.git_utils import get_recent_commits, get_commit_diff
from scanner.secret_detector import SecretDetector


def main():
    parser = argparse.ArgumentParser(
        description="Scan Git repository commits for secrets and sensitive data"
    )
    parser.add_argument(
        "--repo",
        required=True,
        help="Path to Git repository or Git repository URL"
    )
    parser.add_argument(
        "--n",
        type=int,
        default=10,
        help="Number of recent commits to scan (default: 10)"
    )
    parser.add_argument(
        "--out",
        default="report.json",
        help="Output JSON report file (default: report.json)"
    )
    parser.add_argument(
        "--api-key",
        help="OpenAI API key (or set OPENAI_API_KEY env var)"
    )
    parser.add_argument(
        "--model",
        default="gpt-4o-mini",
        help="OpenAI model to use (default: gpt-4o-mini)"
    )
    parser.add_argument(
        "--no-llm",
        action="store_true",
        help="Disable LLM analysis, use only heuristics"
    )
    
    args = parser.parse_args()
    
    # Initialize secret detector
    detector = SecretDetector(
        use_llm=not args.no_llm,
        api_key=args.api_key,
        model=args.model
    )
    
    # Get recent commits
    print(f"Scanning last {args.n} commits in {args.repo}...")
    commits = get_recent_commits(args.repo, args.n)
    
    if not commits:
        print("No commits found or repository not accessible.")
        sys.exit(1)
    
    print(f"Found {len(commits)} commits to analyze.")
    
    # Scan each commit
    findings = []
    for i, commit in enumerate(commits, 1):
        print(f"Analyzing commit {i}/{len(commits)}: {commit['hash'][:8]}...")
        diff = get_commit_diff(args.repo, commit['hash'])
        
        # Analyze commit message
        commit_findings = detector.analyze_text(
            commit['message'],
            context={
                'type': 'commit_message',
                'commit_hash': commit['hash'],
                'author': commit.get('author', ''),
                'date': commit.get('date', '')
            }
        )
        findings.extend(commit_findings)
        
        # Analyze diff
        for file_path, file_diff in diff.items():
            file_findings = detector.analyze_diff(
                file_diff,
                context={
                    'type': 'diff',
                    'commit_hash': commit['hash'],
                    'file_path': file_path
                }
            )
            findings.extend(file_findings)
    
    # Generate report
    report = {
        'repository': args.repo,
        'commits_scanned': len(commits),
        'total_findings': len(findings),
        'findings': findings
    }
    
    # Write report
    output_path = Path(args.out)
    with open(output_path, 'w') as f:
        json.dump(report, f, indent=2)
    
    print(f"\nScan complete!")
    print(f"Total findings: {len(findings)}")
    print(f"Report saved to: {output_path.absolute()}")
    
    if findings:
        print("\nSummary by type:")
        type_counts = {}
        for finding in findings:
            finding_type = finding.get('type', 'unknown')
            type_counts[finding_type] = type_counts.get(finding_type, 0) + 1
        for finding_type, count in sorted(type_counts.items()):
            print(f"  {finding_type}: {count}")


if __name__ == "__main__":
    main()

