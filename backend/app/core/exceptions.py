from __future__ import annotations


class PhishGuardError(Exception):
    status_code: int = 500
    error_code: str = "INTERNAL_ERROR"
    message: str = "An unexpected error occurred"

    def __init__(self, message: str | None = None, **details: object) -> None:
        self.message = message or self.__class__.message
        self.details = details
        super().__init__(self.message)


class ValidationError(PhishGuardError):
    status_code = 422
    error_code = "VALIDATION_ERROR"
    message = "Invalid input"


class URLValidationError(ValidationError):
    error_code = "INVALID_URL"
    message = "The provided URL is not valid"


class RateLimitError(PhishGuardError):
    status_code = 429
    error_code = "RATE_LIMIT_EXCEEDED"
    message = "Too many requests. Please slow down."


class ScanTimeoutError(PhishGuardError):
    status_code = 504
    error_code = "SCAN_TIMEOUT"
    message = "Scan timed out — URL may be unreachable"


class StageError(PhishGuardError):
    status_code = 500
    error_code = "STAGE_ERROR"
    message = "A pipeline stage failed"

    def __init__(self, stage: str, cause: Exception) -> None:
        self.stage = stage
        self.cause = cause
        super().__init__(f"Stage {stage} failed: {cause}")


class ModelNotLoadedError(PhishGuardError):
    status_code = 503
    error_code = "MODEL_NOT_LOADED"
    message = "ML model is not loaded. Run the training pipeline first."


class NotFoundError(PhishGuardError):
    status_code = 404
    error_code = "NOT_FOUND"
    message = "Resource not found"
