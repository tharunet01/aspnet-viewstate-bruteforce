#!/usr/bin/env python3
"""
ASP.NET ViewState Bruteforce Script
===================================

This script attempts to bruteforce ASP.NET ViewState using known validationKey 
and decryptionKey pairs from Microsoft's MSTIC MachineKeys.csv file.

Based on Microsoft's research on publicly disclosed ASP.NET machine keys:
https://www.microsoft.com/en-us/security/blog/2025/02/06/code-injection-attacks-using-publicly-disclosed-asp-net-machine-keys/

Usage:
    python3 viewstate_bruteforce.py <viewstate_data> [options]

Author: Security Research Tool
License: Educational/Research purposes only
"""

import sys
import csv
import base64
import hashlib
import hmac
import argparse
import time
from urllib.parse import unquote
from typing import List, Tuple, Optional
import logging

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class ViewStateBruteforcer:
    """ASP.NET ViewState bruteforce implementation"""
    
    def __init__(self, keys_file: str = "MachineKeys.csv"):
        """
        Initialize the bruteforcer with a keys file
        
        Args:
            keys_file: Path to CSV file containing validationKey,decryptionKey pairs
        """
        self.keys_file = keys_file
        self.key_pairs = []
        self.load_keys()
    
    def load_keys(self):
        """Load validation and decryption keys from CSV file"""
        try:
            with open(self.keys_file, 'r', newline='', encoding='utf-8') as csvfile:
                reader = csv.DictReader(csvfile)
                for row in reader:
                    validation_key = row['validationKey'].strip()
                    decryption_key = row[' decryptionKey'].strip()  # Note the space in column name
                    if validation_key and decryption_key:
                        self.key_pairs.append((validation_key, decryption_key))
            
            logger.info(f"Loaded {len(self.key_pairs)} key pairs from {self.keys_file}")
            
        except FileNotFoundError:
            logger.error(f"Keys file not found: {self.keys_file}")
            sys.exit(1)
        except Exception as e:
            logger.error(f"Error loading keys: {e}")
            sys.exit(1)
    
    def decode_viewstate(self, viewstate_data: str) -> Optional[bytes]:
        """
        Decode base64 ViewState data
        
        Args:
            viewstate_data: Base64 encoded ViewState string
            
        Returns:
            Decoded bytes or None if decoding fails
        """
        try:
            # URL decode if necessary
            if '%' in viewstate_data:
                viewstate_data = unquote(viewstate_data)
            
            # Remove any whitespace
            viewstate_data = viewstate_data.strip()
            
            # Decode base64
            return base64.b64decode(viewstate_data)
        except Exception as e:
            logger.debug(f"Failed to decode ViewState: {e}")
            return None
    
    def extract_viewstate_parts(self, viewstate_bytes: bytes) -> Tuple[Optional[bytes], Optional[bytes], Optional[bytes]]:
        """
        Extract ViewState, MAC, and signature parts
        
        Args:
            viewstate_bytes: Decoded ViewState bytes
            
        Returns:
            Tuple of (viewstate_data, mac, signature) or (None, None, None) if extraction fails
        """
        try:
            # ViewState format: [ViewState][MAC][Signature]
            # MAC is typically 20 bytes (SHA1) or 32 bytes (SHA256)
            # Signature is typically 20 bytes (SHA1) or 32 bytes (SHA256)
            
            if len(viewstate_bytes) < 40:  # Minimum size for MAC + signature
                return None, None, None
            
            # Try different MAC/signature sizes
            for mac_size in [20, 32]:  # SHA1=20, SHA256=32
                for sig_size in [20, 32]:
                    if len(viewstate_bytes) >= mac_size + sig_size:
                        viewstate_data = viewstate_bytes[:-mac_size-sig_size]
                        mac = viewstate_bytes[-mac_size-sig_size:-sig_size]
                        signature = viewstate_bytes[-sig_size:]
                        
                        if len(viewstate_data) > 0:
                            return viewstate_data, mac, signature
            
            return None, None, None
            
        except Exception as e:
            logger.debug(f"Failed to extract ViewState parts: {e}")
            return None, None, None
    
    def verify_mac(self, data: bytes, mac: bytes, validation_key: str) -> bool:
        """
        Verify MAC using validation key
        
        Args:
            data: Data to verify
            mac: Expected MAC
            validation_key: Validation key in hex format
            
        Returns:
            True if MAC is valid, False otherwise
        """
        try:
            # Convert hex key to bytes
            key_bytes = bytes.fromhex(validation_key)
            
            # Try different hash algorithms
            for hash_algo in ['sha1', 'sha256']:
                if hash_algo == 'sha1':
                    expected_mac = hmac.new(key_bytes, data, hashlib.sha1).digest()
                else:
                    expected_mac = hmac.new(key_bytes, data, hashlib.sha256).digest()
                
                if hmac.compare_digest(mac, expected_mac):
                    return True
            
            return False
            
        except Exception as e:
            logger.debug(f"MAC verification failed: {e}")
            return False
    
    def decrypt_viewstate(self, encrypted_data: bytes, decryption_key: str) -> Optional[bytes]:
        """
        Attempt to decrypt ViewState data using decryption key
        
        Args:
            encrypted_data: Encrypted ViewState data
            decryption_key: Decryption key in hex format
            
        Returns:
            Decrypted data or None if decryption fails
        """
        try:
            # Convert hex key to bytes
            key_bytes = bytes.fromhex(decryption_key)
            
            # For this implementation, we'll focus on MAC verification
            # Full decryption would require implementing AES decryption
            # which is more complex and depends on the specific ASP.NET version
            
            # Return the data as-is for now (this is a simplified implementation)
            return encrypted_data
            
        except Exception as e:
            logger.debug(f"Decryption failed: {e}")
            return None
    
    def test_key_pair(self, viewstate_data: str, validation_key: str, decryption_key: str) -> bool:
        """
        Test a single key pair against ViewState data
        
        Args:
            viewstate_data: Base64 encoded ViewState
            validation_key: Validation key to test
            decryption_key: Decryption key to test
            
        Returns:
            True if key pair is valid, False otherwise
        """
        # Decode ViewState
        viewstate_bytes = self.decode_viewstate(viewstate_data)
        if not viewstate_bytes:
            return False
        
        # Extract parts
        data, mac, signature = self.extract_viewstate_parts(viewstate_bytes)
        if not all([data, mac, signature]):
            return False
        
        # Verify MAC
        if self.verify_mac(data, mac, validation_key):
            logger.info(f"Valid MAC found with validation key: {validation_key[:16]}...")
            return True
        
        # Try with signature as MAC
        if self.verify_mac(data, signature, validation_key):
            logger.info(f"Valid signature found with validation key: {validation_key[:16]}...")
            return True
        
        return False
    
    def bruteforce(self, viewstate_data: str, max_keys: Optional[int] = None, 
                   verbose: bool = False) -> List[Tuple[str, str]]:
        """
        Bruteforce ViewState using loaded key pairs
        
        Args:
            viewstate_data: Base64 encoded ViewState to test
            max_keys: Maximum number of keys to test (None for all)
            verbose: Enable verbose output
            
        Returns:
            List of valid (validation_key, decryption_key) pairs
        """
        valid_keys = []
        keys_to_test = self.key_pairs[:max_keys] if max_keys else self.key_pairs
        
        logger.info(f"Starting bruteforce attack on ViewState with {len(keys_to_test)} key pairs...")
        
        start_time = time.time()
        
        for i, (validation_key, decryption_key) in enumerate(keys_to_test, 1):
            if verbose and i % 100 == 0:
                elapsed = time.time() - start_time
                rate = i / elapsed if elapsed > 0 else 0
                logger.info(f"Progress: {i}/{len(keys_to_test)} keys tested ({rate:.1f} keys/sec)")
            
            if self.test_key_pair(viewstate_data, validation_key, decryption_key):
                valid_keys.append((validation_key, decryption_key))
                logger.info(f"SUCCESS! Found valid key pair #{i}:")
                logger.info(f"  Validation Key: {validation_key}")
                logger.info(f"  Decryption Key: {decryption_key}")
                
                # Continue to find all valid keys (some apps might use multiple)
                if not verbose:
                    continue
        
        elapsed = time.time() - start_time
        logger.info(f"Bruteforce completed in {elapsed:.2f} seconds")
        logger.info(f"Found {len(valid_keys)} valid key pair(s)")
        
        return valid_keys

def main():
    """Main function"""
    parser = argparse.ArgumentParser(
        description="ASP.NET ViewState Bruteforce Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 viewstate_bruteforce.py "dDwtMTQ2NzQ5NzQ5NDs7Pj4="
  python3 viewstate_bruteforce.py "dDwtMTQ2NzQ5NzQ5NDs7Pj4=" --max-keys 100 --verbose
  python3 viewstate_bruteforce.py "dDwtMTQ2NzQ5NzQ5NDs7Pj4=" --keys-file custom_keys.csv

Note: This tool is for educational and authorized security testing purposes only.
Unauthorized use against systems you don't own is illegal and unethical.
        """
    )
    
    parser.add_argument('viewstate', help='Base64 encoded ViewState data to bruteforce')
    parser.add_argument('--keys-file', default='MachineKeys.csv', 
                       help='CSV file containing validationKey,decryptionKey pairs (default: MachineKeys.csv)')
    parser.add_argument('--max-keys', type=int, 
                       help='Maximum number of keys to test (default: all)')
    parser.add_argument('--verbose', '-v', action='store_true', 
                       help='Enable verbose output')
    parser.add_argument('--output', '-o', 
                       help='Output file to save valid keys')
    
    args = parser.parse_args()
    
    # Initialize bruteforcer
    try:
        bruteforcer = ViewStateBruteforcer(args.keys_file)
    except Exception as e:
        logger.error(f"Failed to initialize bruteforcer: {e}")
        sys.exit(1)
    
    # Perform bruteforce attack
    try:
        valid_keys = bruteforcer.bruteforce(
            args.viewstate, 
            max_keys=args.max_keys, 
            verbose=args.verbose
        )
        
        # Output results
        if valid_keys:
            print("\n" + "="*80)
            print("VALID KEYS FOUND:")
            print("="*80)
            
            for i, (validation_key, decryption_key) in enumerate(valid_keys, 1):
                print(f"\nKey Pair #{i}:")
                print(f"  Validation Key: {validation_key}")
                print(f"  Decryption Key: {decryption_key}")
                print(f"  Machine Key Config:")
                print(f"    <machineKey validationKey=\"{validation_key}\" decryptionKey=\"{decryption_key}\" />")
            
            # Save to file if requested
            if args.output:
                with open(args.output, 'w') as f:
                    f.write("validationKey,decryptionKey\n")
                    for validation_key, decryption_key in valid_keys:
                        f.write(f"{validation_key},{decryption_key}\n")
                logger.info(f"Valid keys saved to {args.output}")
        else:
            print("\nNo valid keys found.")
            print("The ViewState might be using a custom/unknown key pair.")
    
    except KeyboardInterrupt:
        logger.info("\nBruteforce interrupted by user")
        sys.exit(1)
    except Exception as e:
        logger.error(f"Bruteforce failed: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
