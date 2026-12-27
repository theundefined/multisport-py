"""Custom exceptions for the multisport-py library."""


class MultisportError(Exception):
    """Base exception for the multisport-py library."""


class AuthenticationError(MultisportError):
    """Exception raised for authentication errors."""


class InvalidCredentialsError(AuthenticationError):
    """Exception raised when the server rejects the username or password."""


class APIError(MultisportError):
    """Exception raised for API communication errors."""
