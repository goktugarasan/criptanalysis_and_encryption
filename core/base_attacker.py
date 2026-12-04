from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass
class AttackResult:
    """Standardized output returned by every cryptanalysis module."""

    recovered_plaintext: str | bytes | None
    recovered_key: Any = None
    elapsed_ms: float = 0.0
    accuracy: float | None = None  # Percentage (0.0 - 100.0) when ground truth is known
    metadata: dict[str, Any] = field(default_factory=dict)  # e.g., frequency tables, steps


class BaseAttacker(ABC):
    """Abstract base class that all 10 cryptanalysis modules should inherit from."""

    name: str = "Unnamed Attack"
    target_cipher: str = "Unnamed Cipher"

    @abstractmethod
    def crack(self, ciphertext: str | bytes, **kwargs: Any) -> AttackResult:
        """Attempt to break the ciphertext and return an AttackResult."""
        raise NotImplementedError
