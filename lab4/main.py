#!/usr/bin/env python3
"""
Main Entry Point for Laboratory Work No. 4: DES Block Cipher (Task 2.11).
Course: Cryptography & Security (CS)
Author: Șoimu Ionuț (FAF-243)
Supervisor: Zaica Maia
"""

import sys
import argparse
from des_tables import IP_INV, format_permutation_table
from des_core import parse_32bit_input, random_bits, hex_to_bits
from des_task2_11 import (
    execute_task2_11,
    format_task2_11_report,
    run_interactive_task2_11,
)


def display_ip_inv_table() -> None:
    """Displays the Inverse Initial Permutation table used in Task 2.11."""
    print("\n" + "=" * 60)
    print(" DES FINAL PERMUTATION MATRIX (IP^-1) ")
    print("=" * 60)
    print(format_permutation_table(IP_INV, cols=8, title="Table IP^-1 (Final Permutation)"))
    print("=" * 60)


def main():
    parser = argparse.ArgumentParser(
        description="Laboratory Work No. 4: DES Block Cipher (Task 2.11 - Final Block Determination)"
    )
    parser.add_argument("--l16", type=str, help="32-bit register L16 (8 hex chars or 32 binary digits)")
    parser.add_argument("--r16", type=str, help="32-bit register R16 (8 hex chars or 32 binary digits)")
    parser.add_argument("--random", action="store_true", help="Generate random 32-bit L16 and R16 registers")
    parser.add_argument("--test-vector", action="store_true", help="Run standard FIPS 46-3 test vector")
    parser.add_argument("--table", action="store_true", help="Display Table IP^-1 (Final Permutation)")

    args = parser.parse_args()

    if args.table:
        display_ip_inv_table()
        return

    if args.test_vector:
        _, _, l16 = hex_to_bits("43423234", 32)
        _, _, r16 = hex_to_bits("0A4CD995", 32)
        res = execute_task2_11(l16, r16)
        print(format_task2_11_report(res))
        return

    if args.random:
        l16 = random_bits(32)
        r16 = random_bits(32)
        res = execute_task2_11(l16, r16)
        print(format_task2_11_report(res))
        return

    if args.l16 and args.r16:
        is_v_l, err_l, l16 = parse_32bit_input(args.l16)
        if not is_v_l:
            print(f"L16 error: {err_l}")
            sys.exit(1)
        is_v_r, err_r, r16 = parse_32bit_input(args.r16)
        if not is_v_r:
            print(f"R16 error: {err_r}")
            sys.exit(1)

        res = execute_task2_11(l16, r16)
        print(format_task2_11_report(res))
        return

    # Interactive Menu
    while True:
        print("\n" + "=" * 60)
        print(" LABORATORY WORK NO. 4: DES BLOCK CIPHER (TASK 2.11) ")
        print(" Course: Cryptography & Security | UTM FCIM FAF-243 ")
        print(" Author: Șoimu Ionuț | Supervisor: Zaica Maia ")
        print("=" * 60)
        print("  1. Task 2.11: Determine Final Ciphertext Block from L16 and R16")
        print("  2. Display Table IP^-1 (Final Permutation)")
        print("  3. Exit")
        print("=" * 60)
        try:
            choice = input("Enter choice (1-3): ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nExiting application. Goodbye!")
            break

        if choice == "1":
            run_interactive_task2_11()
        elif choice == "2":
            display_ip_inv_table()
        elif choice == "3":
            print("Exiting application. Goodbye!")
            break
        else:
            print("Invalid selection. Please choose an option between 1 and 3.")


if __name__ == "__main__":
    main()
