"""Thin async wrappers over Salesforce REST, Tooling, Metadata, and Bulk APIs.
No business logic, no DB access. Every request passes the read-only transport guard."""

from .auth import AuthError, OrgAuth, sfdx_org_auth
from .bulk import BulkClient, BulkError
from .rest import RestClient
from .transport import AsyncClient, WriteAttemptError, is_allowed

__all__ = [
    "AsyncClient",
    "AuthError",
    "BulkClient",
    "BulkError",
    "OrgAuth",
    "RestClient",
    "WriteAttemptError",
    "is_allowed",
    "sfdx_org_auth",
]
