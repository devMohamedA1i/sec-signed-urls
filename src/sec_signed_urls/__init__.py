"""Expiring HMAC signed URLs."""

from .core import VerifyResult, sign_url, verify_url

__version__ = "0.1.0"
__all__ = ["VerifyResult", "sign_url", "verify_url"]
