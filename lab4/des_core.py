"""
Core Bit Operations and Validation Routines for Task 2.11.
Course: Cryptography & Security (CS)
Laboratory Work No. 4: Block Ciphers - Data Encryption Standard (DES)
Author: Șoimu Ionuț (FAF-243)
Supervisor: Zaica Maia
"""

import os
from typing import List, Tuple, Optional


def permute(bits: List[int], table: List[int]) -> List[int]:
    """Applies a 1-indexed permutation/selection table to a bit sequence."""
    return [bits[pos - 1] for pos in table]


def hex_to_bits(hex_str: str, expected_bits: int = 32) -> Tuple[bool, Optional[str], List[int]]:
    """Converts a hexadecimal string to a list of integer bits (0 or 1)."""
    cleaned = "".join(hex_str.split())
    expected_hex_chars = expected_bits // 4

    if not cleaned:
        return False, "Error: Hexadecimal string cannot be empty.", []

    if len(cleaned) != expected_hex_chars:
        return (
            False,
            f"Error: Expected exactly {expected_hex_chars} hex characters ({expected_bits} bits), "
            f"got {len(cleaned)} characters ('{cleaned}').",
            [],
        )

    try:
        val = int(cleaned, 16)
    except ValueError:
        return False, f"Error: Invalid hexadecimal input '{cleaned}'.", []

    bits = [(val >> (expected_bits - 1 - i)) & 1 for i in range(expected_bits)]
    return True, None, bits


def bin_to_bits(bin_str: str, expected_bits: int = 32) -> Tuple[bool, Optional[str], List[int]]:
    """Converts a binary string to a list of integer bits (0 or 1)."""
    cleaned = "".join(bin_str.split())

    if not cleaned:
        return False, "Error: Binary string cannot be empty.", []

    if len(cleaned) != expected_bits:
        return (
            False,
            f"Error: Expected exactly {expected_bits} binary digits (0 or 1), got {len(cleaned)} digits.",
            [],
        )

    for ch in cleaned:
        if ch not in ("0", "1"):
            return False, f"Error: Invalid binary character '{ch}'. Only '0' and '1' are permitted.", []

    bits = [int(ch) for ch in cleaned]
    return True, None, bits


def parse_32bit_input(raw_input: str) -> Tuple[bool, Optional[str], List[int]]:
    """
    Parses a 32-bit register value (L16 or R16) from hex (8 chars) or binary (32 chars).
    """
    cleaned = "".join(raw_input.split())
    if len(cleaned) == 8:
        return hex_to_bits(cleaned, 32)
    elif len(cleaned) == 32 and all(c in "01" for c in cleaned):
        return bin_to_bits(cleaned, 32)
    elif len(cleaned) == 32:
        return False, "Error: 32-character input must contain binary digits (0 or 1).", []
    else:
        return (
            False,
            f"Error: Input must be either 8 hex characters or 32 binary digits (received {len(cleaned)} chars).",
            [],
        )


def bits_to_hex(bits: List[int]) -> str:
    """Converts a bit list to an uppercase hexadecimal string."""
    val = 0
    for b in bits:
        val = (val << 1) | b
    hex_len = (len(bits) + 3) // 4
    return f"{val:0{hex_len}X}"


def bits_to_bin_str(bits: List[int], chunk_size: int = 8) -> str:
    """Formats a bit list into space-separated chunks for readable output."""
    raw = "".join(str(b) for b in bits)
    if chunk_size <= 0:
        return raw
    return " ".join(raw[i : i + chunk_size] for i in range(0, len(raw), chunk_size))


def random_bits(n: int = 32) -> List[int]:
    """Cryptographically generates n pseudo-random bits."""
    byte_count = (n + 7) // 8
    rand_bytes = os.urandom(byte_count)
    bits: List[int] = []
    for byte in rand_bytes:
        for shift in range(7, -1, -1):
            if len(bits) < n:
                bits.append((byte >> shift) & 1)
    return bits
