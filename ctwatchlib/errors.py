class CtwatchError(Exception):
    """Base error for ctwatch."""


class ConfigError(CtwatchError):
    """Invalid configuration or missing prerequisite."""


class HttpError(CtwatchError):
    def __init__(self, status, message, body=b"", headers=None):
        super().__init__(message)
        self.status = status
        self.body = body
        self.headers = headers or {}
