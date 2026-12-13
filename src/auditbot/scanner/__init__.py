"""Secret detection and codebase scanning package."""

from auditbot.scanner.codebase import scan_directory, scan_file, scan_git_history, scan_staged_git, scan_text

__all__ = ["scan_directory", "scan_file", "scan_git_history", "scan_staged_git", "scan_text"]
