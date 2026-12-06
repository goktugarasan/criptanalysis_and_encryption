"""Shared Miller-Rabin primality testing and prime generation helpers."""
from __future__ import annotations

import random


def is_probable_prime(n: int, rounds: int = 12) -> bool:
    """Miller-Rabin primality test from scratch."""
    if n < 2:
        return False
    small_primes = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29)
    if n in small_primes:
        return True
    if any(n % sp == 0 for sp in small_primes):
        return False

    # Write n - 1 as 2^r * d
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

    for _ in range(rounds):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits: int) -> int:
    """Generate a random prime of the requested bit length."""
    if bits < 8:
        raise ValueError("Each prime must be at least 8 bits so n > 256 for UTF-8 bytes.")
    while True:
        candidate = random.getrandbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(candidate):
            return candidate


def next_prime(start: int) -> int:
    """Return the first prime >= start."""
    candidate = start if start % 2 == 1 else start + 1
    while not is_probable_prime(candidate):
        candidate += 2
    return candidate


def generate_safe_prime(bits: int) -> tuple[int, int]:
    """Generate a safe prime p = 2q + 1 where both p and q are prime."""
    if bits < 10:
        raise ValueError("Bit length must be at least 10 so p > 256 for UTF-8 bytes.")
    while True:
        q = random.getrandbits(bits - 1) | (1 << (bits - 2)) | 1
        if is_probable_prime(q):
            p = 2 * q + 1
            if is_probable_prime(p):
                return p, q
