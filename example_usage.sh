#!/bin/bash
# Example usage script for ASP.NET ViewState Bruteforce Tool

echo "ASP.NET ViewState Bruteforce Tool - Example Usage"
echo "================================================="
echo

# Generate test ViewState
echo "1. Generating test ViewState data..."
python3 test_viewstate.py
echo

# Test with the generated ViewState (limited keys for demo)
echo "2. Testing bruteforce with generated ViewState (first 10 keys)..."
python3 viewstate_bruteforce.py "VGVzdFZpZXdTdGF0ZURhdGExMjNMat24dntQj3369pd7kVwAcAkK1kxq3bh2e1CPffr2l3uRXABwCQrW" --max-keys 10 --verbose
echo

# Test with invalid data
echo "3. Testing with invalid ViewState data..."
python3 viewstate_bruteforce.py "invalid_data" --max-keys 5
echo

echo "Example completed!"
echo
echo "For real usage, replace the ViewState with actual data from a target application."
echo "Remember: Only use this tool on systems you own or have explicit permission to test!"
