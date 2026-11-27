"""
DES Final Permutation Table (FIPS PUB 46-3 Specification).
Course: Cryptography & Security (CS)
Laboratory Work No. 4: Block Ciphers - Data Encryption Standard (DES)
Author: Șoimu Ionuț (FAF-243)
Supervisor: Zaica Maia
"""

from typing import List

# Final Permutation (IP^-1 / FP) - 64 bits
# The table utilized in Task 2.11 to produce the final 64-bit ciphertext block.
IP_INV: List[int] = [
    40,  8, 48, 16, 56, 24, 64, 32,
    39,  7, 47, 15, 55, 23, 63, 31,
    38,  6, 46, 14, 54, 22, 62, 30,
    37,  5, 45, 13, 53, 21, 61, 29,
    36,  4, 44, 12, 52, 20, 60, 28,
    35,  3, 43, 11, 51, 19, 59, 27,
    34,  2, 42, 10, 50, 18, 58, 26,
    33,  1, 41,  9, 49, 17, 57, 25,
]


def format_permutation_table(table: List[int], cols: int = 8, title: str = "") -> str:
    """Formats a 1D permutation table into a clean aligned matrix string."""
    header = f"=== {title} ===\n" if title else ""
    rows = []
    for i in range(0, len(table), cols):
        row = table[i : i + cols]
        rows.append("  " + "  ".join(f"{val:>2}" for val in row))
    return header + "\n".join(rows)
