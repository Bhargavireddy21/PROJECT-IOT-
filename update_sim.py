"""
Secure Firmware Update Simulation

This script simulates a secure firmware update process by verifying the integrity
of a mock firmware file using a checksum.
"""
import hashlib
import os
from crypto.spongent_hash import spongent_hash

def generate_checksum(file_path, algorithm='sha256'):
    """
    Generates a checksum for a file using the specified algorithm.
    Supports 'sha256' and 'spongent'.
    """
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"File not found at {file_path}")
        
    with open(file_path, 'rb') as f:
        file_data = f.read()
        
    if algorithm == 'sha256':
        return hashlib.sha256(file_data).hexdigest()
    elif algorithm == 'spongent':
        return spongent_hash(file_data).hex()
    else:
        raise ValueError("Unsupported hash algorithm. Choose 'sha256' or 'spongent'.")

def verify_firmware(file_path, expected_checksum, algorithm='sha256'):
    """
    Verifies the integrity of the firmware file by comparing its checksum
    with the expected checksum.
    """
    try:
        calculated_checksum = generate_checksum(file_path, algorithm)
        print(f"Calculated Checksum: {calculated_checksum}")
        print(f"Expected Checksum:   {expected_checksum}")
        
        if calculated_checksum == expected_checksum:
            print("\nResult: Secure Firmware. Integrity verified.")
            return True
        else:
            print("\nResult: Compromised Firmware! Checksum mismatch.")
            return False
    except FileNotFoundError as e:
        print(e)
        return False

if __name__ == '__main__':
    # --- Simulation Setup ---
    
    # 1. Create a mock firmware file
    firmware_content = b"This is the content of the mock firmware file. Version 1.0.0."
    firmware_path = "mock_firmware.bin"
    with open(firmware_path, "wb") as f:
        f.write(firmware_content)
        
    # 2. Generate its "official" checksum (e.g., provided by the manufacturer)
    official_checksum_sha256 = generate_checksum(firmware_path, 'sha256')
    official_checksum_spongent = generate_checksum(firmware_path, 'spongent')

    # --- Simulation Scenarios ---

    print("--- Scenario 1: Verifying a secure firmware file (SHA256) ---")
    verify_firmware(firmware_path, official_checksum_sha256, 'sha256')
    
    print("\n--- Scenario 2: Verifying a secure firmware file (SPONGENT) ---")
    verify_firmware(firmware_path, official_checksum_spongent, 'spongent')

    # 3. Simulate a compromised firmware file
    compromised_content = b"This is a tampered version of the firmware. Malicious code added."
    with open(firmware_path, "wb") as f:
        f.write(compromised_content)
        
    print("\n--- Scenario 3: Verifying a compromised firmware file (SHA256) ---")
    verify_firmware(firmware_path, official_checksum_sha256, 'sha256')
    
    # Clean up the mock file
    os.remove(firmware_path)
