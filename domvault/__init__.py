"""DOMVault — Browser-Agent Sandbox & DOM Isolation Gateway."""

__version__ = "1.0.0"

from .audit import AuditLog, AuditReceipt
from .policy import NetworkDecision, PolicyEngine, TaintLevel, TaskPolicy

__all__ = [
    "__version__",
    "AuditLog",
    "AuditReceipt",
    "NetworkDecision",
    "PolicyEngine",
    "TaintLevel",
    "TaskPolicy",
]
