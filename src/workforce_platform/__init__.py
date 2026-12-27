"""AI Workforce Platform — Phase 3 inter-agent handoffs and observability."""

from workforce_platform.api import app, create_app
from workforce_platform.handoffs import (
    ContractValidationError,
    HandoffEngine,
    HITLGateError,
    WorkflowName,
)
from workforce_platform.signing import (
    DEFAULT_REPLAY_WINDOW_SECONDS,
    SIGNATURE_HEADER,
    TIMESTAMP_HEADER,
    InvalidSignatureError,
    MissingSignatureError,
    ReplayWindowError,
    SignatureError,
    build_signed_headers,
    sign_payload,
    verify_signature,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "app",
    "create_app",
    "HandoffEngine",
    "WorkflowName",
    "ContractValidationError",
    "HITLGateError",
    "SIGNATURE_HEADER",
    "TIMESTAMP_HEADER",
    "DEFAULT_REPLAY_WINDOW_SECONDS",
    "SignatureError",
    "MissingSignatureError",
    "ReplayWindowError",
    "InvalidSignatureError",
    "sign_payload",
    "build_signed_headers",
    "verify_signature",
]
