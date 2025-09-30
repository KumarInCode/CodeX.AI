import os
import json
from fastapi.middleware.cors import CORSMiddleware
from typing import List, Dict, Any, Literal, Optional
from fastapi import FastAPI, HTTPException, UploadFile, File
from pydantic import BaseModel
from dotenv import load_dotenv
from pathlib import Path
import io
from openpyxl import Workbook
from fastapi.responses import StreamingResponse
import asyncio

# Semantic Kernel imports
import semantic_kernel as sk
from semantic_kernel.agents import ChatCompletionAgent
from semantic_kernel.contents import ChatHistory, AuthorRole
from semantic_kernel.connectors.ai.open_ai import AzureChatCompletion
from semantic_kernel.kernel import Kernel

load_dotenv()

app = FastAPI(
    title="Code Analysis API",
    description="An API to analyze code snippets for quality, best practices, and security vulnerabilities using Semantic Kernel agents.",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

SUPPORTED_EXTENSIONS = {
    '.py': 'python',
    '.js': 'javascript',
    '.ts': 'typescript',
    '.jsx': 'javascript',
    '.tsx': 'typescript',
    '.java': 'java',
    '.c': 'c',
    '.cpp': 'cpp',
    '.h': 'c',
    '.hpp': 'cpp',
    '.cs': 'csharp',
    '.php': 'php',
    '.rb': 'ruby',
    '.go': 'go',
    '.rs': 'rust',
    '.swift': 'swift',
    '.kt': 'kotlin',
    '.scala': 'scala',
    '.html': 'html',
    '.css': 'css',
    '.sql': 'sql',
    '.sh': 'bash',
    '.yml': 'yaml',
    '.yaml': 'yaml',
    '.json': 'json',
    '.xml': 'xml',
    '.dockerfile': 'dockerfile',
    '.md': 'markdown'
}

class CodeInput(BaseModel):
    """Defines the structure for the incoming request body."""
    code: str
    language: str

class FileAnalysis(BaseModel):
    """Analysis for a single file."""
    filename: str
    language: str
    file_size: int
    issues_count: int
    critical_issues: int
    warning_issues: int
    info_issues: int
    analysis: Dict[str, Any]

class Issue(BaseModel):
    """Defines the structure for a single issue in the analysis report."""
    id: int
    type: Literal["warning", "critical", "info"]
    category: str
    line: int
    code: str
    message: str
    explanation: str
    suggestion: str
    riskLevel: Literal["Low", "Medium", "High"]

class AnalysisResponse(BaseModel):
    """Complete analysis response structure."""
    issues: List[Issue]

class ZipAnalysisResponse(BaseModel):
    """Complete ZIP analysis response structure."""
    total_files: int
    analyzed_files: int
    skipped_files: int
    total_issues: int
    critical_issues: int
    warning_issues: int
    info_issues: int
    files: List[FileAnalysis]
    overall_summary: str
    project_insights: Dict[str, Any]

class SingleFileResponse(BaseModel):
    """Single file analysis response structure."""
    filename: str
    language: str
    file_size: int
    issues_count: int
    critical_issues: int
    warning_issues: int
    info_issues: int
    issues: List[Issue]

class IssuesRequest(BaseModel):
    issues: List[Issue]

# Environment variables
AZURE_OPENAI_ENDPOINT = os.getenv("AZURE_OPENAI_ENDPOINT")
AZURE_OPENAI_API_KEY = os.getenv("AZURE_OPENAI_API_KEY")
API_VERSION = os.getenv("API_VERSION", "2024-02-15-preview")
CHAT_GPT_MODEL = os.getenv("CHAT_GPT_MODEL")

def detect_language(file_path: str, content: str) -> Optional[str]:
    """Detect programming language from file extension and content."""
    file_ext = Path(file_path).suffix.lower()
    
    # First try extension mapping
    if file_ext in SUPPORTED_EXTENSIONS:
        return SUPPORTED_EXTENSIONS[file_ext]
    
    # For files without extension, try to detect from content
    content_lower = content.lower().strip()
    if content_lower.startswith('#!/usr/bin/env python') or 'import ' in content_lower or 'def ' in content_lower:
        return 'python'
    elif 'function ' in content_lower or 'const ' in content_lower or 'let ' in content_lower:
        return 'javascript'
    elif 'public class' in content_lower or 'import java' in content_lower:
        return 'java'
    elif '#include' in content_lower or 'int main(' in content_lower:
        return 'c'
    
    return None


class SemanticKernelCodeAnalyzer:

    def __init__(self, model_name: str = CHAT_GPT_MODEL):
        """Initializes the SemanticKernelCodeAnalyzer."""
        self.model_name = model_name
        self.kernel = None
        self.style_agent = None
        self.security_agent = None
        self._initialize_kernel_and_agents()

    def _initialize_kernel_and_agents(self):
        """Initialize the Semantic Kernel and create specialized agents."""
        try:
            # Initialize kernel
            self.kernel = Kernel()
            
            # Add Azure OpenAI chat completion service
            chat_service = AzureChatCompletion(
                deployment_name=self.model_name,
                endpoint=AZURE_OPENAI_ENDPOINT,
                api_key=AZURE_OPENAI_API_KEY,
                api_version=API_VERSION,
            )
            
            self.kernel.add_service(chat_service)

            # Create specialized agents
            self._create_style_agent()
            self._create_security_agent()

        except Exception as e:
            print(f"Error initializing Semantic Kernel: {e}")
            raise ValueError(f"Failed to initialize Semantic Kernel: {e}")

    def _create_style_agent(self):
        """Create an agent specialized in code style and best practices analysis."""
        style_instructions = """
        You are a code quality expert specializing in identifying specific coding issues. Focus on concrete, actionable problems in the code rather than general best practices advice. Your analysis should be precise and specific to the actual code patterns found.

        Analyze code for specific issues in these categories:
        - Syntax Errors: Actual syntax problems, malformed statements
        - Indentation Issues: Inconsistent spacing, mixed tabs/spaces, improper alignment
        - Variable Naming: Non-descriptive names like 'x', 'temp', 'data1', inconsistent naming conventions
        - Function Complexity: Functions that are too long, nested too deeply
        - Code Duplication: Repeated code blocks, similar logic in multiple places
        - Missing Documentation: Functions/classes without docstrings or comments
        - Unused Variables: Variables declared but never used
        - Magic Numbers: Hard-coded numbers without explanation
        - Memory Leaks: Unclosed resources, missing cleanup
        - Performance Anti-patterns: Inefficient algorithms, unnecessary loops
        - Error Handling: Missing try-catch blocks, not handling exceptions
        - Deprecated Features: Use of outdated language features or libraries

        Always respond with valid JSON format without markdown formatting.
        Be specific about what exactly is wrong with each piece of code.
        """

        # Get the chat completion service from the kernel
        chat_service = self.kernel.get_service(type=AzureChatCompletion)
        
        self.style_agent = ChatCompletionAgent(
            service=chat_service,
            name="StyleAgent",
            instructions=style_instructions
        )

    def _create_security_agent(self):
        """Create an agent specialized in security vulnerability analysis."""
        security_instructions = """
        You are a security expert specializing in identifying specific security vulnerabilities in code. Focus on concrete security flaws rather than theoretical concerns.

        Identify specific security issues in these categories:
        - Hardcoded Secrets: API keys, passwords, tokens, connection strings in plain text
        - SQL Injection: Direct string concatenation in SQL queries, unsanitized inputs
        - Cross-Site Scripting (XSS): Unescaped user input in web output
        - Path Traversal: User input used in file paths without validation
        - Command Injection: User input passed to system commands
        - Insecure Cryptography: Weak encryption, hardcoded keys, deprecated algorithms
        - Authentication Bypass: Missing authentication checks, weak session management
        - Authorization Flaws: Missing access controls, privilege escalation risks
        - Input Validation: Unvalidated user inputs, missing sanitization
        - Information Disclosure: Sensitive data in logs, error messages, debug output
        - Insecure Deserialization: Unsafe deserialization of untrusted data
        - CSRF Vulnerabilities: Missing CSRF protection in state-changing operations

        Always respond with valid JSON format without markdown formatting.
        Focus on actual vulnerabilities present in the code, not general security advice.
        """

        # Get the chat completion service from the kernel
        chat_service = self.kernel.get_service(type=AzureChatCompletion)
        
        self.security_agent = ChatCompletionAgent(
            service=chat_service,
            name="SecurityAgent", 
            instructions=security_instructions
        )

    async def _analyze_with_agent(self, agent: ChatCompletionAgent, prompt: str) -> str:
        """
        Send a prompt to a specific agent and return its response.

        Args:
            agent: The ChatCompletionAgent to use
            prompt: The complete prompt to send to the agent

        Returns:
            The agent's response content, or a JSON string with an error message.
        """
        try:
            # Create a chat history for the conversation
            chat_history = ChatHistory()
            chat_history.add_user_message(prompt)

            # Get response from agent
            async for response in agent.invoke(chat_history):
                if response.content:
                    return str(response.content)
            
            return json.dumps({"issues": [], "summary": "No response from agent"})

        except Exception as e:
            print(f"Error calling Semantic Kernel agent: {e}")
            error_response = {
                "issues": [],
                "summary": f"Failed to call the agent: {e}"
            }
            return json.dumps(error_response)

    async def check_code_style_and_practices(self, code: str, language: str) -> str:
        """
        Analyze code for specific coding issues using style agent.
        """
        prompt = f"""
You are a code quality analysis expert. Analyze the following {language} code and identify specific, concrete issues - not general best practices advice.

CRITICAL REQUIREMENTS:
1. Focus on SPECIFIC issues you can actually see in the code
2. Use PRECISE categories that describe the exact problem
3. Output ONLY valid JSON - no markdown, no commentary
4. Be specific about line numbers and code snippets

For each issue found:
- Use incremental integer `id` starting at 1
- `type`: "warning" | "critical" | "info"
- `category`: Use ONE of these SPECIFIC categories:
  * "Syntax Error" - for malformed code, missing semicolons, brackets
  * "Indentation Issue" - for spacing problems, mixed tabs/spaces
  * "Variable Naming" - for unclear names like 'x', 'temp', 'data1'
  * "Function Complexity" - for functions that are too long/complex
  * "Code Duplication" - for repeated code blocks
  * "Missing Documentation" - for functions without docstrings/comments
  * "Unused Variable" - for declared but unused variables
  * "Magic Number" - for unexplained hardcoded numbers
  * "Memory Leak" - for unclosed resources, missing cleanup
  * "Performance Issue" - for inefficient algorithms, unnecessary operations
  * "Error Handling" - for missing exception handling
  * "Deprecated Feature" - for outdated language features

- `line`: exact line number where issue occurs
- `code`: the problematic code snippet (keep it minimal)
- `message`: short, specific description of what's wrong
- `explanation`: why this specific pattern is problematic (2-3 sentences)
- `suggestion`: concrete fix for this specific issue
- `riskLevel`: "Low" | "Medium" | "High"

Risk level rules:
- Syntax Error, Memory Leak, Error Handling issues → High
- Function Complexity, Performance Issue, Code Duplication → Medium  
- Variable Naming, Indentation Issue, Missing Documentation, Magic Number, Unused Variable, Deprecated Feature → Low

Code to analyze:
```{language}
{code}
```

Required JSON format (no other text):
{{
"issues": [
{{
"id": 1,
"type": "warning",
"category": "Variable Naming",
"line": 5,
"code": "x = getData()",
"message": "Variable name 'x' is not descriptive",
"explanation": "Using single-letter variable names makes code harder to understand and maintain.",
"suggestion": "Rename variable to describe its purpose, e.g., 'user_data' or 'api_response'",
"riskLevel": "Low"
}}
],
"summary": "Found X specific issues in code quality and structure"
}}

If no issues found: {{"issues": [], "summary": "No specific code quality issues detected"}}
"""
        return await self._analyze_with_agent(self.style_agent, prompt)

    async def check_code_security(self, code: str, language: str) -> str:
        """
        Analyze code for specific security vulnerabilities using security agent.
        """
        prompt = f"""
You are a security vulnerability expert. Analyze the following {language} code for SPECIFIC security flaws that you can actually see in the code.

CRITICAL REQUIREMENTS:
1. Identify CONCRETE security vulnerabilities, not theoretical concerns
2. Use PRECISE categories for actual security flaws found
3. Output ONLY valid JSON - no markdown, no commentary
4. Focus on exploitable vulnerabilities in the provided code

For each vulnerability found:
- Use incremental integer `id` starting at 1
- `type`: "warning" | "critical" | "info"
- `category`: Use ONE of these SPECIFIC security categories:
  * "Hardcoded Secret" - API keys, passwords, tokens in plain text (e.g., api_key = "abc123")
  * "SQL Injection" - Direct string concatenation in SQL queries
  * "Cross-Site Scripting" - Unescaped user input in HTML output
  * "Path Traversal" - User input in file paths without validation
  * "Command Injection" - User input passed to system commands
  * "Insecure Cryptography" - Weak encryption, hardcoded crypto keys
  * "Authentication Bypass" - Missing authentication checks
  * "Authorization Flaw" - Missing access control checks
  * "Input Validation" - Unvalidated/unsanitized user inputs
  * "Information Disclosure" - Sensitive data in logs/errors/debug output
  * "Insecure Deserialization" - Unsafe deserialization of data
  * "CSRF Vulnerability" - Missing CSRF protection

- `line`: exact line number where vulnerability exists
- `code`: the vulnerable code snippet (keep it minimal but show the flaw)
- `message`: specific description of the security flaw
- `explanation`: why this creates a security vulnerability (2-3 sentences)
- `suggestion`: concrete steps to fix this specific vulnerability
- `riskLevel`: "Low" | "Medium" | "High"

Risk level rules:
- Hardcoded Secret, SQL Injection, Command Injection, Authentication Bypass → High
- Cross-Site Scripting, Path Traversal, Authorization Flaw, Input Validation, Insecure Cryptography → Medium
- Information Disclosure, CSRF Vulnerability, Insecure Deserialization → Medium (unless critical data)

Code to analyze:
```{language}
{code}
```

Required JSON format (no other text):
{{
"issues": [
{{
"id": 1,
"type": "critical",
"category": "Hardcoded Secret",
"line": 12,
"code": "api_key = \"sk-1234567890abcdef\"",
"message": "API key hardcoded in source code",
"explanation": "Hardcoded API keys can be extracted from source code and used by attackers to access your services.",
"suggestion": "Move API key to environment variable or secure configuration file, use os.getenv('API_KEY')",
"riskLevel": "High"
}}
],
"summary": "Found X specific security vulnerabilities"
}}

If no vulnerabilities found: {{"issues": [], "summary": "No specific security vulnerabilities detected"}}
"""
        return await self._analyze_with_agent(self.security_agent, prompt)

    async def analyze_single_file(self, content: str, language: str, filename: str) -> Dict[str, Any]:
        """
        Analyze a single file combining both style and security analysis.
        """
        style_report_raw = await self.check_code_style_and_practices(content, language)
        security_report_raw = await self.check_code_security(content, language)

        all_issues = []
        
        # Safely parse and combine style issues
        try:
            style_report = json.loads(style_report_raw)
            if "issues" in style_report and isinstance(style_report["issues"], list):
                all_issues.extend(style_report["issues"])
        except json.JSONDecodeError:
            print("--- Could not parse Style Report from LLM ---")
            print(style_report_raw)
            print("---------------------------------------------")
            
        # Safely parse and combine security issues
        try:
            security_report = json.loads(security_report_raw)
            if "issues" in security_report and isinstance(security_report["issues"], list):
                all_issues.extend(security_report["issues"])
        except json.JSONDecodeError:
            print("--- Could not parse Security Report from LLM ---")
            print(security_report_raw)
            print("------------------------------------------------")

        # Re-number issues
        for i, issue in enumerate(all_issues):
            issue['id'] = i + 1

        return {
            "issues": all_issues,
            "filename": filename,
            "language": language,
            "file_size": len(content)
        }


@app.post("/analyze", response_model=List[Issue])
async def analyze_code(request: CodeInput) -> List[Issue]:
    """
    Analyzes a given code snippet and returns a list of issues using Semantic Kernel agents.

    - **code**: The source code to analyze.
    - **language**: The programming language of the code (e.g., 'python', 'javascript').
    """
    try:
        analyzer = SemanticKernelCodeAnalyzer()
    except ValueError as e:
        raise HTTPException(status_code=500, detail=str(e))

    style_report_raw = await analyzer.check_code_style_and_practices(request.code, request.language)
    security_report_raw = await analyzer.check_code_security(request.code, request.language)

    all_issues = []
    
    # Safely parse and combine style issues
    try:
        style_report = json.loads(style_report_raw)
        if "issues" in style_report and isinstance(style_report["issues"], list):
            all_issues.extend(style_report["issues"])
    except json.JSONDecodeError:
        print("--- Could not parse Style Report from LLM ---")
        print(style_report_raw)
        print("---------------------------------------------")
        
    # Safely parse and combine security issues
    try:
        security_report = json.loads(security_report_raw)
        if "issues" in security_report and isinstance(security_report["issues"], list):
            all_issues.extend(security_report["issues"])
    except json.JSONDecodeError:
        print("--- Could not parse Security Report from LLM ---")
        print(security_report_raw)
        print("------------------------------------------------")

    # Re-number issues
    for i, issue in enumerate(all_issues):
        issue['id'] = i + 1

    return all_issues


@app.post("/analyze-file", response_model=SingleFileResponse)
async def analyze_single_file(file: UploadFile = File(...)):
    """
    Analyzes a single uploaded code file using Semantic Kernel agents.
    """
    try:
        analyzer = SemanticKernelCodeAnalyzer()
    except ValueError as e:
        raise HTTPException(status_code=500, detail=str(e))

    # Read file content
    try:
        content = await file.read()
        content = content.decode('utf-8', errors='ignore')
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Error reading file: {str(e)}")

    # Detect language
    language = detect_language(file.filename, content)
    if not language:
        raise HTTPException(status_code=400, detail="Unsupported file type or unable to detect programming language")

    # Analyze the file
    analysis = await analyzer.analyze_single_file(content, language, file.filename)
    issues = analysis.get('issues', [])
    
    # Count issues by type
    critical_issues = sum(1 for issue in issues if issue.get('type') == 'critical')
    warning_issues = sum(1 for issue in issues if issue.get('type') == 'warning')
    info_issues = sum(1 for issue in issues if issue.get('type') == 'info')

    return SingleFileResponse(
        filename=file.filename,
        language=language,
        file_size=len(content),
        issues_count=len(issues),
        critical_issues=critical_issues,
        warning_issues=warning_issues,
        info_issues=info_issues,
        issues=issues
    )


@app.post("/export-issues-excel")
async def export_issues_excel(payload: IssuesRequest):
    wb = Workbook()
    ws = wb.active
    ws.title = "Issues"
 
    # Write header row
    headers = [
        "ID", "Type", "Category", "Line", "Code",
        "Message", "Explanation", "Suggestion", "Risk Level"
    ]
    ws.append(headers)
 
    # Write issues rows
    for issue in payload.issues:
        ws.append([
            issue.id,
            issue.type,
            issue.category,
            issue.line,
            issue.code,
            issue.message,
            issue.explanation,
            issue.suggestion,
            issue.riskLevel
        ])
 
    # Save to in-memory buffer
    buffer = io.BytesIO()
    wb.save(buffer)
    buffer.seek(0)
 
    # Return as downloadable file
    return StreamingResponse(
        buffer,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": "attachment; filename=issues.xlsx"}
    )


if __name__ == "__main__":
    print("To run this app with Semantic Kernel agents, use the command:")
    print("uvicorn app2:app --reload")