"""Secret detection using heuristics and LLM analysis."""

import re
import math
import os
from typing import List, Dict, Any, Optional
import json


class SecretDetector:
    """Detects secrets using regex patterns, entropy analysis, and LLM."""
    
    # Common secret patterns
    SECRET_PATTERNS = {
        'api_key': [
            r'(?i)(api[_-]?key|apikey)\s*[:=]\s*["\']?([a-zA-Z0-9_\-]{20,})["\']?',
            r'(?i)(api[_-]?token)\s*[:=]\s*["\']?([a-zA-Z0-9_\-]{20,})["\']?',
        ],
        'password': [
            r'(?i)(password|passwd|pwd)\s*[:=]\s*["\']?([^\s"\']{8,})["\']?',
            r'(?i)(secret[_-]?key)\s*[:=]\s*["\']?([a-zA-Z0-9_\-]{16,})["\']?',
        ],
        'token': [
            r'(?i)(bearer\s+token|access[_-]?token)\s*[:=]\s*["\']?([a-zA-Z0-9_\-\.]{20,})["\']?',
            r'(?i)(oauth[_-]?token)\s*[:=]\s*["\']?([a-zA-Z0-9_\-]{20,})["\']?',
        ],
        'aws_key': [
            r'(?i)(aws[_-]?access[_-]?key[_-]?id)\s*[:=]\s*["\']?(AKIA[0-9A-Z]{16})["\']?',
            r'(?i)(aws[_-]?secret[_-]?access[_-]?key)\s*[:=]\s*["\']?([a-zA-Z0-9/+=]{40})["\']?',
        ],
        'private_key': [
            r'-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----',
            r'-----BEGIN\s+EC\s+PRIVATE\s+KEY-----',
            r'-----BEGIN\s+DSA\s+PRIVATE\s+KEY-----',
        ],
        'credential': [
            r'(?i)(credential|credentials)\s*[:=]\s*["\']?([a-zA-Z0-9_\-]{16,})["\']?',
        ],
        'database_url': [
            r'(?i)(database[_-]?url|db[_-]?url)\s*[:=]\s*["\']?(postgres|mysql|mongodb)://[^\s"\']+["\']?',
        ],
    }
    
    def __init__(
        self,
        use_llm: bool = True,
        api_key: Optional[str] = None,
        model: str = "gpt-4o-mini"
    ):
        """
        Initialize secret detector.
        
        Args:
            use_llm: Whether to use LLM for analysis
            api_key: OpenAI API key (or set OPENAI_API_KEY env var)
            model: OpenAI model to use
        """
        self.use_llm = use_llm
        self.api_key = api_key or os.getenv('OPENAI_API_KEY')
        self.model = model
        
        if self.use_llm and not self.api_key:
            print("Warning: LLM analysis requested but no API key provided. Using heuristics only.")
            self.use_llm = False
    
    def calculate_entropy(self, text: str) -> float:
        """Calculate Shannon entropy of a string."""
        if not text:
            return 0
        
        # Count character frequencies
        char_counts = {}
        for char in text:
            char_counts[char] = char_counts.get(char, 0) + 1
        
        # Calculate entropy
        length = len(text)
        entropy = 0
        for count in char_counts.values():
            probability = count / length
            entropy -= probability * math.log2(probability)
        
        return entropy
    
    def is_high_entropy(self, text: str, threshold: float = 4.0) -> bool:
        """Check if a string has high entropy (likely random/secret)."""
        if len(text) < 16:
            return False
        return self.calculate_entropy(text) >= threshold
    
    def find_pattern_matches(self, text: str) -> List[Dict[str, Any]]:
        """Find matches using regex patterns."""
        findings = []
        
        for finding_type, patterns in self.SECRET_PATTERNS.items():
            for pattern in patterns:
                for match in re.finditer(pattern, text):
                    matched_text = match.group(0)
                    
                    # Extract the actual secret value if available
                    if match.lastindex and match.lastindex >= 2:
                        secret_value = match.group(2)
                    else:
                        secret_value = matched_text
                    
                    # Calculate line number
                    line_num = text[:match.start()].count('\n') + 1
                    
                    # Get context snippet
                    start = max(0, match.start() - 50)
                    end = min(len(text), match.end() + 50)
                    snippet = text[start:end].replace('\n', ' ')
                    
                    findings.append({
                        'type': finding_type,
                        'matched_text': matched_text[:100],  # Truncate for safety
                        'secret_value': secret_value[:50] if secret_value else None,
                        'line': line_num,
                        'offset': match.start(),
                        'snippet': snippet,
                        'confidence': 'high',
                        'method': 'regex',
                        'rationale': f'Matched {finding_type} pattern'
                    })
        
        return findings
    
    def find_high_entropy_strings(self, text: str) -> List[Dict[str, Any]]:
        """Find high-entropy strings that might be secrets."""
        findings = []
        
        # Look for strings that look like secrets (alphanumeric, long, high entropy)
        # Match potential secret values (quoted strings, assignments, etc.)
        patterns = [
            r'["\']([a-zA-Z0-9_\-/+=]{32,})["\']',  # Long quoted strings
            r'[:=]\s*([a-zA-Z0-9_\-/+=]{32,})',     # Assignment values
        ]
        
        for pattern in patterns:
            for match in re.finditer(pattern, text):
                candidate = match.group(1)
                
                # Skip if it's clearly not a secret (e.g., long URLs, hashes in comments)
                if any(skip in text[max(0, match.start()-20):match.end()].lower() 
                       for skip in ['http://', 'https://', '//', '#', '/*']):
                    continue
                
                if self.is_high_entropy(candidate):
                    line_num = text[:match.start()].count('\n') + 1
                    start = max(0, match.start() - 50)
                    end = min(len(text), match.end() + 50)
                    snippet = text[start:end].replace('\n', ' ')
                    
                    findings.append({
                        'type': 'high_entropy_string',
                        'matched_text': candidate[:100],
                        'secret_value': candidate[:50],
                        'line': line_num,
                        'offset': match.start(),
                        'snippet': snippet,
                        'confidence': 'medium',
                        'method': 'entropy',
                        'rationale': f'High entropy string (entropy: {self.calculate_entropy(candidate):.2f})'
                    })
        
        return findings
    
    def analyze_with_llm(self, text: str, context: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Analyze text using LLM for context-aware secret detection."""
        if not self.use_llm or not self.api_key:
            return []
        
        try:
            import openai
            
            client = openai.OpenAI(api_key=self.api_key)
            
            # Prepare prompt
            text_type = context.get('type', 'text')
            prompt = f"""Analyze the following {text_type} for potential secrets or sensitive data.

Look for:
- API keys, tokens, passwords
- Private keys, certificates
- Database credentials
- AWS/cloud service credentials
- Any other sensitive information

{text_type.upper()}:
{text[:4000]}

Respond with a JSON array of findings. Each finding should have:
- type: category of secret (e.g., "api_key", "password", "token", "private_key")
- location: approximate location in text (line number or description)
- snippet: relevant snippet showing the context
- confidence: "high", "medium", or "low"
- rationale: brief explanation

If no secrets are found, return an empty array [].

Format your response as valid JSON only, no markdown or extra text."""

            response = client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": "You are a security expert analyzing code for secrets. Respond only with valid JSON."},
                    {"role": "user", "content": prompt}
                ],
                temperature=0.1,
                max_tokens=1000
            )
            
            response_text = response.choices[0].message.content.strip()
            
            # Remove markdown code blocks if present
            if response_text.startswith('```'):
                response_text = response_text.split('```')[1]
                if response_text.startswith('json'):
                    response_text = response_text[4:]
                response_text = response_text.strip()
            
            llm_findings = json.loads(response_text)
            
            # Convert to our format
            formatted_findings = []
            for finding in llm_findings:
                formatted_findings.append({
                    'type': finding.get('type', 'unknown'),
                    'matched_text': finding.get('snippet', '')[:100],
                    'line': finding.get('location', 'unknown'),
                    'snippet': finding.get('snippet', ''),
                    'confidence': finding.get('confidence', 'medium'),
                    'method': 'llm',
                    'rationale': finding.get('rationale', 'LLM detected potential secret')
                })
            
            return formatted_findings
            
        except Exception as e:
            print(f"Warning: LLM analysis failed: {e}")
            return []
    
    def analyze_text(self, text: str, context: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Analyze text for secrets."""
        findings = []
        
        # Pattern matching
        findings.extend(self.find_pattern_matches(text))
        
        # Entropy analysis
        findings.extend(self.find_high_entropy_strings(text))
        
        # LLM analysis
        if self.use_llm:
            llm_findings = self.analyze_with_llm(text, context)
            findings.extend(llm_findings)
        
        # Add context to all findings
        for finding in findings:
            finding.update({
                'commit_hash': context.get('commit_hash'),
                'file_path': context.get('file_path'),
                'context_type': context.get('type', 'unknown')
            })
        
        return findings
    
    def analyze_diff(self, diff: str, context: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Analyze a Git diff for secrets."""
        findings = []
        
        # Extract added lines (secrets are usually in additions)
        added_lines = []
        current_line = 0
        for line in diff.split('\n'):
            if line.startswith('@@'):
                # Parse line numbers from diff header
                match = re.search(r'\+(\d+)', line)
                if match:
                    current_line = int(match.group(1))
            elif line.startswith('+') and not line.startswith('+++'):
                added_lines.append((current_line, line[1:]))
                current_line += 1
        
        # Analyze added lines
        added_text = '\n'.join([line for _, line in added_lines])
        if added_text:
            findings.extend(self.analyze_text(added_text, context))
        
        # Also analyze the full diff for context
        full_findings = self.analyze_text(diff, context)
        
        # Merge and deduplicate
        seen = set()
        merged_findings = []
        for finding in findings + full_findings:
            key = (finding.get('type'), finding.get('line'), finding.get('offset'))
            if key not in seen:
                seen.add(key)
                merged_findings.append(finding)
        
        return merged_findings

