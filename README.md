# ASP.NET ViewState Bruteforce Tool

A Python script to bruteforce ASP.NET ViewState using known validationKey and decryptionKey pairs from Microsoft's MSTIC MachineKeys.csv file.

## Overview

This tool is based on Microsoft's research on publicly disclosed ASP.NET machine keys that have been used in code injection attacks. The script attempts to validate ViewState data against over 3,700 known key pairs to identify vulnerable applications.

**Reference**: [Microsoft Security Blog - Code injection attacks using publicly disclosed ASP.NET machine keys](https://www.microsoft.com/en-us/security/blog/2025/02/06/code-injection-attacks-using-publicly-disclosed-asp-net-machine-keys/)

## Features

- **Comprehensive Key Database**: Uses Microsoft's official list of 3,714 publicly disclosed machine keys
- **Multiple Hash Algorithms**: Supports SHA1 and SHA256 for MAC verification
- **Flexible Input**: Handles URL-encoded and raw base64 ViewState data
- **Progress Tracking**: Shows real-time progress and testing rate
- **Verbose Output**: Detailed logging for debugging and analysis
- **Results Export**: Save valid keys to CSV file for further analysis

## Files

- `viewstate_bruteforce.py` - Main bruteforce script
- `MachineKeys.csv` - Database of known validationKey/decryptionKey pairs (3,714 entries)
- `test_viewstate.py` - Test script to generate sample ViewState data
- `requirements.txt` - Python dependencies (none required - uses standard library)

## Installation

1. Clone or download the files
2. Ensure Python 3.6+ is installed
3. No additional dependencies required (uses Python standard library)

```bash
# Make scripts executable
chmod +x viewstate_bruteforce.py test_viewstate.py
```

## Usage

### Basic Usage

```bash
python3 viewstate_bruteforce.py "dDwtMTQ2NzQ5NzQ5NDs7Pj4="
```

### Advanced Usage

```bash
# Test with limited keys and verbose output
python3 viewstate_bruteforce.py "dDwtMTQ2NzQ5NzQ5NDs7Pj4=" --max-keys 100 --verbose

# Use custom keys file
python3 viewstate_bruteforce.py "dDwtMTQ2NzQ5NzQ5NDs7Pj4=" --keys-file custom_keys.csv

# Save results to file
python3 viewstate_bruteforce.py "dDwtMTQ2NzQ5NzQ5NDs7Pj4=" --output valid_keys.csv
```

### Command Line Options

- `viewstate` - Base64 encoded ViewState data to bruteforce (required)
- `--keys-file` - CSV file containing key pairs (default: MachineKeys.csv)
- `--max-keys` - Maximum number of keys to test (default: all)
- `--verbose, -v` - Enable verbose output with progress updates
- `--output, -o` - Output file to save valid keys

## Testing

Generate test ViewState data:

```bash
python3 test_viewstate.py
```

This will create a sample ViewState with a known key pair for testing the bruteforce tool.

## How It Works

1. **ViewState Parsing**: Decodes base64 ViewState and extracts data, MAC, and signature components
2. **Key Loading**: Loads validationKey/decryptionKey pairs from CSV file
3. **MAC Verification**: Tests each key pair by verifying the Message Authentication Code
4. **Result Reporting**: Reports any valid key pairs found

### ViewState Structure

ASP.NET ViewState typically has this structure:
```
[ViewState Data][MAC][Signature]
```

The script attempts to:
- Extract these components using different size assumptions (SHA1=20 bytes, SHA256=32 bytes)
- Verify the MAC using HMAC with the validation key
- Report successful matches

## Security Considerations

⚠️ **IMPORTANT DISCLAIMERS**:

1. **Authorized Use Only**: This tool is intended for educational purposes and authorized security testing only
2. **Legal Compliance**: Only use against systems you own or have explicit permission to test
3. **Responsible Disclosure**: If you find vulnerabilities, follow responsible disclosure practices
4. **No Warranty**: This tool is provided as-is without any warranty

## Example Output

```
2025-01-XX XX:XX:XX - INFO - Loaded 3714 key pairs from MachineKeys.csv
2025-01-XX XX:XX:XX - INFO - Starting bruteforce attack on ViewState with 3714 key pairs...
2025-01-XX XX:XX:XX - INFO - Progress: 100/3714 keys tested (45.2 keys/sec)
2025-01-XX XX:XX:XX - INFO - Valid MAC found with validation key: 184aa46d81341172...
2025-01-XX XX:XX:XX - INFO - SUCCESS! Found valid key pair #156:
2025-01-XX XX:XX:XX - INFO -   Validation Key: 184aa46d813411727da0dc9e64186bb9907289b5aab4b320d26fff5ea45d8e3d
2025-01-XX XX:XX:XX - INFO -   Decryption Key: f9296862f602bb3f1cae692588f76a8024fa528763cb3ef3c26e301d832aa54e

================================================================================
VALID KEYS FOUND:
================================================================================

Key Pair #1:
  Validation Key: 184aa46d813411727da0dc9e64186bb9907289b5aab4b320d26fff5ea45d8e3d
  Decryption Key: f9296862f602bb3f1cae692588f76a8024fa528763cb3ef3c26e301d832aa54e
  Machine Key Config:
    <machineKey validationKey="184aa46d813411727da0dc9e64186bb9907289b5aab4b320d26fff5ea45d8e3d" decryptionKey="f9296862f602bb3f1cae692588f76a8024fa528763cb3ef3c26e301d832aa54e" />
```

## Mitigation

If your application is vulnerable:

1. **Generate Unique Keys**: Create new, unique machine keys for your application
2. **Rotate Keys Regularly**: Implement a key rotation strategy
3. **Secure Storage**: Store machine keys securely, not in public repositories
4. **Enable ViewState MAC**: Ensure `enableViewStateMac="true"` in web.config
5. **Encrypt ViewState**: Set `viewStateEncryptionMode="Always"` for sensitive data

## References

- [Microsoft Security Blog - Code injection attacks using publicly disclosed ASP.NET machine keys](https://www.microsoft.com/en-us/security/blog/2025/02/06/code-injection-attacks-using-publicly-disclosed-asp-net-machine-keys/)
- [Microsoft MSTIC MachineKeys.csv](https://github.com/microsoft/mstic/blob/master/RapidReleaseTI/MachineKeys.csv)
- [ASP.NET ViewState Security](https://learn.microsoft.com/en-us/aspnet/web-forms/overview/getting-started/getting-started-with-aspnet-45-web-forms/aspnet-web-forms-page-life-cycle-overview#view-state)

## License

This tool is provided for educational and authorized security testing purposes only. Use responsibly and in compliance with applicable laws and regulations.