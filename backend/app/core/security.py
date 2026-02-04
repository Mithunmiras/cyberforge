"""
PROMETHEUS v2.0 - Security Utilities
Core security functions: hashing, encryption, token generation, and validation.
"""

import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional, Tuple

from cryptography.fernet import Fernet
from jose import JWTError, jwt
from passlib.context import CryptContext

from app.core.config import settings

# Password hashing context
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


class TokenService:
    """JWT token generation and validation service."""

    @staticmethod
    def create_access_token(
        data: Dict[str, Any],
        expires_delta: Optional[timedelta] = None,
    ) -> str:
        """Create a JWT access token."""
        to_encode = data.copy()
        expire = datetime.now(timezone.utc) + (
            expires_delta or timedelta(minutes=settings.access_token_expire_minutes)
        )
        to_encode.update({
            "exp": expire,
            "iat": datetime.now(timezone.utc),
            "type": "access",
        })
        return jwt.encode(
            to_encode,
            settings.jwt_secret_key,
            algorithm=settings.jwt_algorithm,
        )

    @staticmethod
    def create_refresh_token(
        data: Dict[str, Any],
        expires_delta: Optional[timedelta] = None,
    ) -> str:
        """Create a JWT refresh token."""
        to_encode = data.copy()
        expire = datetime.now(timezone.utc) + (
            expires_delta or timedelta(days=settings.refresh_token_expire_days)
        )
        to_encode.update({
            "exp": expire,
            "iat": datetime.now(timezone.utc),
            "type": "refresh",
            "jti": secrets.token_urlsafe(32),
        })
        return jwt.encode(
            to_encode,
            settings.jwt_secret_key,
            algorithm=settings.jwt_algorithm,
        )

    @staticmethod
    def decode_token(token: str) -> Optional[Dict[str, Any]]:
        """Decode and validate a JWT token."""
        try:
            payload = jwt.decode(
                token,
                settings.jwt_secret_key,
                algorithms=[settings.jwt_algorithm],
            )
            return payload
        except JWTError:
            return None

    @staticmethod
    def create_token_pair(user_id: str, tenant_id: str, roles: list[str]) -> Tuple[str, str]:
        """Create both access and refresh tokens."""
        data = {
            "sub": user_id,
            "tenant_id": tenant_id,
            "roles": roles,
        }
        access_token = TokenService.create_access_token(data)
        refresh_token = TokenService.create_refresh_token(data)
        return access_token, refresh_token


class PasswordService:
    """Password hashing and verification service."""

    @staticmethod
    def hash_password(password: str) -> str:
        """Hash a password using bcrypt."""
        return pwd_context.hash(password)

    @staticmethod
    def verify_password(plain_password: str, hashed_password: str) -> bool:
        """Verify a password against its hash."""
        return pwd_context.verify(plain_password, hashed_password)


class HashingService:
    """Content hashing for audit and integrity verification."""

    @staticmethod
    def hash_content(content: str, algorithm: str = "sha256") -> str:
        """Generate a hash of content for audit logging."""
        if algorithm == "sha256":
            return hashlib.sha256(content.encode()).hexdigest()
        elif algorithm == "sha512":
            return hashlib.sha512(content.encode()).hexdigest()
        elif algorithm == "md5":
            return hashlib.md5(content.encode()).hexdigest()
        else:
            raise ValueError(f"Unsupported algorithm: {algorithm}")

    @staticmethod
    def hash_prompt(prompt: str) -> str:
        """Generate a SHA-256 hash of a prompt for audit trails."""
        return HashingService.hash_content(prompt, "sha256")

    @staticmethod
    def verify_integrity(content: str, expected_hash: str, algorithm: str = "sha256") -> bool:
        """Verify content integrity against expected hash."""
        actual_hash = HashingService.hash_content(content, algorithm)
        return hmac.compare_digest(actual_hash, expected_hash)


class EncryptionService:
    """Symmetric encryption for sensitive data."""

    def __init__(self, key: Optional[bytes] = None) -> None:
        """Initialize with encryption key."""
        if key is None:
            # Derive key from JWT secret (for demo purposes)
            key = hashlib.sha256(settings.jwt_secret_key.encode()).digest()
            key = Fernet.generate_key()  # In production, use proper key management
        self.fernet = Fernet(key)

    def encrypt(self, data: str) -> str:
        """Encrypt string data."""
        return self.fernet.encrypt(data.encode()).decode()

    def decrypt(self, encrypted_data: str) -> str:
        """Decrypt string data."""
        return self.fernet.decrypt(encrypted_data.encode()).decode()


class APIKeyService:
    """API key generation and validation."""

    PREFIX = "prm"  # PROMETHEUS prefix

    @staticmethod
    def generate_api_key() -> Tuple[str, str]:
        """Generate a new API key and its hash."""
        # Format: prm_live_<random>
        random_part = secrets.token_urlsafe(32)
        api_key = f"{APIKeyService.PREFIX}_live_{random_part}"
        key_hash = HashingService.hash_content(api_key)
        return api_key, key_hash

    @staticmethod
    def validate_api_key_format(api_key: str) -> bool:
        """Validate API key format."""
        if not api_key:
            return False
        parts = api_key.split("_")
        return (
            len(parts) == 3
            and parts[0] == APIKeyService.PREFIX
            and parts[1] in ["live", "test"]
            and len(parts[2]) > 20
        )

    @staticmethod
    def hash_api_key(api_key: str) -> str:
        """Hash API key for storage."""
        return HashingService.hash_content(api_key)


def generate_request_id() -> str:
    """Generate a unique request ID for tracing."""
    return f"req_{secrets.token_urlsafe(16)}"


def generate_correlation_id() -> str:
    """Generate a correlation ID for distributed tracing."""
    return f"cor_{secrets.token_urlsafe(12)}"
