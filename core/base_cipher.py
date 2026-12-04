from abc import ABC, abstractmethod
from typing import Any


class BaseCipher(ABC):
    """Abstract base class that all 10 cipher implementations should inherit from."""

    name: str = "Unnamed Cipher"
    category: str = "General"

    @abstractmethod
    def encrypt(self, plaintext: str | bytes, key: Any) -> str | bytes:
        """Encrypt plaintext using the given key."""
        raise NotImplementedError

    @abstractmethod
    def decrypt(self, ciphertext: str | bytes, key: Any) -> str | bytes:
        """Decrypt ciphertext using the given key."""
        raise NotImplementedError
