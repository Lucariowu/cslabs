"""
Task 2.11 Implementation: Final Ciphertext Block Generation from L16 and R16.
Course: Cryptography & Security (CS)
Laboratory Work No. 4: Block Ciphers - Data Encryption Standard (DES)
Author: Șoimu Ionuț (FAF-243)
Supervisor: Zaica Maia
"""

from typing import List, Dict, Any
from des_tables import IP_INV, format_permutation_table
from des_core import (
    permute,
    bits_to_hex,
    bits_to_bin_str,
    parse_32bit_input,
    random_bits,
    hex_to_bits,
)


def execute_task2_11(l16_bits: List[int], r16_bits: List[int]) -> Dict[str, Any]:
    """
    Executes Task 2.11 of Laboratory 4:
    Given L16 (32 bits) and R16 (32 bits):
    1. Recombines registers into the 64-bit preoutput block (R16 concatenated with L16).
    2. Applies the Inverse Initial Permutation (IP^-1).
    3. Produces the final 64-bit ciphertext block in hexadecimal.
    """
    assert len(l16_bits) == 32, "L16 must be exactly 32 bits"
    assert len(r16_bits) == 32, "R16 must be exactly 32 bits"

    # Preoutput block is R16 followed by L16 (FIPS 46-3 specification)
    preoutput_bits = r16_bits + l16_bits

    # Apply Final Permutation IP^-1
    cipher_bits = permute(preoutput_bits, IP_INV)
    cipher_hex = bits_to_hex(cipher_bits)

    # Detailed mapping trace for each of the 64 bits
    bit_steps = []
    for out_idx, src_pos in enumerate(IP_INV):
        bit_val = preoutput_bits[src_pos - 1]
        src_origin = f"R16[{src_pos:>2}]" if src_pos <= 32 else f"L16[{src_pos - 32:>2}]"
        bit_steps.append(
            {
                "out_bit": out_idx + 1,
                "src_table_pos": src_pos,
                "src_origin": src_origin,
                "bit_val": bit_val,
            }
        )

    return {
        "L16_bits": l16_bits,
        "L16_hex": bits_to_hex(l16_bits),
        "R16_bits": r16_bits,
        "R16_hex": bits_to_hex(r16_bits),
        "preoutput_bits": preoutput_bits,
        "preoutput_hex": bits_to_hex(preoutput_bits),
        "cipher_bits": cipher_bits,
        "cipher_hex": cipher_hex,
        "bit_steps": bit_steps,
    }


def format_task2_11_report(result: Dict[str, Any]) -> str:
    """Formats full step-by-step output matching the laboratory requirements."""
    lines: List[str] = []
    lines.append("=" * 70)
    lines.append(" TASK 2.11: FINAL CIPHERTEXT BLOCK DETERMINATION (DES IP^-1)")
    lines.append("=" * 70)

    # 1. Inputs
    lines.append("\n[STEP 1] INPUT REGISTERS FROM ROUND 16:")
    lines.append(f"  L16 (Hex)   : 0x{result['L16_hex']}")
    lines.append(f"  L16 (Binary): {bits_to_bin_str(result['L16_bits'], 8)}")
    lines.append(f"  R16 (Hex)   : 0x{result['R16_hex']}")
    lines.append(f"  R16 (Binary): {bits_to_bin_str(result['R16_bits'], 8)}")

    # 2. Preoutput Block Formation
    lines.append("\n[STEP 2] PREOUTPUT BLOCK FORMATION (R16 || L16):")
    lines.append("  According to FIPS 46-3, the 32-bit registers are not swapped after round 16.")
    lines.append("  They are concatenated as: Preoutput = R16 (bits 1..32) || L16 (bits 33..64).")
    lines.append(f"  Preoutput (Hex)   : 0x{result['preoutput_hex']}")
    lines.append(f"  Preoutput (Binary): {bits_to_bin_str(result['preoutput_bits'], 8)}")

    # 3. Permutation Table
    lines.append("\n[STEP 3] INVERSE INITIAL PERMUTATION TABLE (IP^-1 / Final Permutation):")
    lines.append(format_permutation_table(IP_INV, cols=8, title="Table IP^-1 (8x8)"))

    # 4. Bit-by-Bit Transformation Summary
    lines.append("\n[STEP 4] BIT-BY-BIT MAPPING TRACE:")
    lines.append("  Byte  Out Bit  IP^-1 Pos  Source Register  Bit Value")
    lines.append("  " + "-" * 54)
    for b in range(8):
        byte_bits = result["bit_steps"][b * 8 : (b + 1) * 8]
        byte_val_str = "".join(str(step["bit_val"]) for step in byte_bits)
        byte_hex = f"{int(byte_val_str, 2):02X}"
        for step in byte_bits:
            lines.append(
                f"    {b + 1}     {step['out_bit']:>2}        {step['src_table_pos']:>2}       "
                f"{step['src_origin']:<15}      {step['bit_val']}"
            )
        lines.append(f"  --> Byte {b + 1} Binary: {byte_val_str} (Hex: 0x{byte_hex})")
        if b < 7:
            lines.append("  " + "-" * 54)

    # 5. Final Block Representation
    lines.append("\n[STEP 5] FINAL ENCRYPTED MESSAGE BLOCK:")
    formatted_hex = " ".join(result["cipher_hex"][i : i + 2] for i in range(0, 16, 2))
    lines.append(f"  Ciphertext (Binary) : {bits_to_bin_str(result['cipher_bits'], 8)}")
    lines.append(f"  Ciphertext (Hex raw): {result['cipher_hex']}")
    lines.append(f"  Ciphertext (Hex fmt): 0x{result['cipher_hex']} ({formatted_hex})")
    lines.append("=" * 70)

    return "\n".join(lines)


def prompt_for_register(prompt_name: str) -> List[int]:
    """Interactively prompts user for a 32-bit register with error validation."""
    while True:
        raw = input(f"Enter {prompt_name} (8 hex chars or 32 binary digits): ").strip()
        is_valid, err, bits = parse_32bit_input(raw)
        if is_valid:
            return bits
        print(f"{err} Please try again.")


def run_interactive_task2_11():
    """Sub-menu interface for Task 2.11 execution."""
    while True:
        print("\n" + "-" * 60)
        print(" TASK 2.11: FINAL BLOCK CALCULATION FROM L16 AND R16 ")
        print("-" * 60)
        print("  1. Enter custom L16 and R16 (Hex or Binary)")
        print("  2. Generate random L16 and R16 (Random 32-bit registers)")
        print("  3. Load standard FIPS 46-3 test vector")
        print("  4. Display IP^-1 Permutation Table")
        print("  5. Return to main menu")
        print("-" * 60)

        choice = input("Select an option (1-5): ").strip()

        if choice == "1":
            print("\nEnter 32-bit registers for Round 16:")
            l16 = prompt_for_register("L16")
            r16 = prompt_for_register("R16")
            res = execute_task2_11(l16, r16)
            print()
            print(format_task2_11_report(res))

        elif choice == "2":
            print("\nGenerating cryptographically random 32-bit registers...")
            l16 = random_bits(32)
            r16 = random_bits(32)
            res = execute_task2_11(l16, r16)
            print()
            print(format_task2_11_report(res))

        elif choice == "3":
            print("\nLoading standard FIPS 46-3 test vector:")
            print("  L16 = 0x43423234")
            print("  R16 = 0x0A4CD995")
            print("  Expected Ciphertext: 0x85E813540F0AB405")
            _, _, l16 = hex_to_bits("43423234", 32)
            _, _, r16 = hex_to_bits("0A4CD995", 32)
            res = execute_task2_11(l16, r16)
            print()
            print(format_task2_11_report(res))

        elif choice == "4":
            print("\n" + format_permutation_table(IP_INV, cols=8, title="Table IP^-1 (Final Permutation)"))

        elif choice == "5":
            break

        else:
            print("Invalid option. Please choose between 1 and 5.")
