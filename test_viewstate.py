#!/usr/bin/env python3
"""
Test script for ASP.NET ViewState Bruteforce Tool
=================================================

This script generates sample ViewState data for testing the bruteforce tool.
"""

import base64
import hashlib
import hmac
import sys
import os

def generate_test_viewstate(validation_key: str, decryption_key: str, data: str = "test_data") -> str:
    """
    Generate a test ViewState with known keys for testing purposes
    
    Args:
        validation_key: Validation key in hex format
        decryption_key: Decryption key in hex format  
        data: Test data to include in ViewState
        
    Returns:
        Base64 encoded ViewState
    """
    # Convert data to bytes
    data_bytes = data.encode('utf-8')
    
    # Generate MAC using validation key
    key_bytes = bytes.fromhex(validation_key)
    mac = hmac.new(key_bytes, data_bytes, hashlib.sha1).digest()
    
    # Generate signature (simplified - just use MAC again)
    signature = mac
    
    # Combine: data + mac + signature
    viewstate_bytes = data_bytes + mac + signature
    
    # Encode as base64
    return base64.b64encode(viewstate_bytes).decode('utf-8')

def main():
    """Generate test ViewState data"""
    
    # Use a known key pair from the MachineKeys.csv
    validation_key = "184aa46d813411727da0dc9e64186bb9907289b5aab4b320d26fff5ea45d8e3d"
    decryption_key = "f9296862f602bb3f1cae692588f76a8024fa528763cb3ef3c26e301d832aa54e"
    
    # Generate test ViewState
    test_data = "TestViewStateData123"
    viewstate = generate_test_viewstate(validation_key, decryption_key, test_data)
    
    print("Test ViewState Generated:")
    print("=" * 50)
    print(f"Validation Key: {validation_key}")
    print(f"Decryption Key: {decryption_key}")
    print(f"Test Data: {test_data}")
    print(f"Generated ViewState: {viewstate}")
    print()
    print("To test the bruteforce tool, run:")
    print(f"python3 viewstate_bruteforce.py \"{viewstate}\" --max-keys 10 --verbose")
    print()
    print("Expected result: The tool should find the matching key pair.")

if __name__ == "__main__":
    main()
