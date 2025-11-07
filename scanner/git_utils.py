"""Git repository utilities for fetching commits and diffs."""

import subprocess
import re
from typing import List, Dict, Any, Optional
from pathlib import Path


# Global cache for cloned repositories
_cloned_repos = {}

def _get_repo_dir(repo_path: str, n: int) -> Optional[Path]:
    """
    Get the repository directory, cloning if necessary.
    
    Returns:
        Path to repository directory, or None if error
    """
    # If it's a URL, clone it temporarily
    if repo_path.startswith(('http://', 'https://', 'git@')):
        # Use cache if available
        if repo_path in _cloned_repos:
            repo_dir = _cloned_repos[repo_path]
            if repo_dir.exists():
                return repo_dir
        
        import tempfile
        
        temp_dir = tempfile.mkdtemp(prefix='git_scan_')
        repo_dir = Path(temp_dir) / "repo"
        
        try:
            subprocess.run(
                ['git', 'clone', '--depth', str(n + 10), repo_path, str(repo_dir)],
                check=True,
                capture_output=True,
                timeout=300  # 5 minute timeout
            )
            _cloned_repos[repo_path] = repo_dir
            return repo_dir
        except subprocess.CalledProcessError as e:
            print(f"Error cloning repository: {e.stderr.decode() if e.stderr else str(e)}")
            return None
        except subprocess.TimeoutExpired:
            print(f"Timeout cloning repository: {repo_path}")
            return None
    else:
        repo_dir = Path(repo_path)
        if not repo_dir.exists():
            print(f"Repository path does not exist: {repo_path}")
            return None
        if not (repo_dir / '.git').exists():
            print(f"Path is not a Git repository: {repo_path}")
            return None
        return repo_dir


def get_recent_commits(repo_path: str, n: int) -> List[Dict[str, Any]]:
    """
    Get the last N commits from a Git repository.
    
    Args:
        repo_path: Path to Git repository or Git URL
        n: Number of commits to retrieve
        
    Returns:
        List of commit dictionaries with hash, message, author, date
    """
    repo_dir = _get_repo_dir(repo_path, n)
    if not repo_dir:
        return []
    
    # Get commit log
    try:
        result = subprocess.run(
            ['git', 'log', f'-{n}', '--pretty=format:%H|%an|%ae|%ad|%s', '--date=iso'],
            cwd=repo_dir,
            capture_output=True,
            text=True,
            check=True
        )
    except subprocess.CalledProcessError as e:
        print(f"Error getting commits: {e.stderr}")
        return []
    
    commits = []
    for line in result.stdout.strip().split('\n'):
        if not line:
            continue
        
        parts = line.split('|', 4)
        if len(parts) >= 5:
            commits.append({
                'hash': parts[0],
                'author': parts[1],
                'email': parts[2],
                'date': parts[3],
                'message': parts[4]
            })
    
    return commits


def get_commit_diff(repo_path: str, commit_hash: str) -> Dict[str, str]:
    """
    Get the diff for a specific commit.
    
    Args:
        repo_path: Path to Git repository or Git URL
        commit_hash: Commit hash
        
    Returns:
        Dictionary mapping file paths to their diffs
    """
    repo_dir = _get_repo_dir(repo_path, 10)  # Use small n for diff fetching
    if not repo_dir:
        return {}
    
    try:
        # Get list of changed files
        result = subprocess.run(
            ['git', 'show', '--name-only', '--pretty=format:', commit_hash],
            cwd=repo_dir,
            capture_output=True,
            text=True,
            check=True
        )
        
        files = [f.strip() for f in result.stdout.strip().split('\n') if f.strip()]
        
        # Get diff for each file
        diff_dict = {}
        for file_path in files:
            try:
                diff_result = subprocess.run(
                    ['git', 'show', commit_hash, '--', file_path],
                    cwd=repo_dir,
                    capture_output=True,
                    text=True,
                    check=True
                )
                diff_dict[file_path] = diff_result.stdout
            except subprocess.CalledProcessError:
                # File might have been deleted
                continue
        
        return diff_dict
    except subprocess.CalledProcessError as e:
        print(f"Error getting diff for commit {commit_hash}: {e.stderr}")
        return {}

