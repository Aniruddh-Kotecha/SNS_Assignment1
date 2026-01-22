"""
crypto_utils.py
Refactored Cryptographic Primitives:
- AES-128-CBC (via cryptography library)
- Manual PKCS#7 padding implementation
- HMAC-SHA256 for integrity
- SHA-256 based key evolution and derivation
"""

import os
import hmac
import hashlib

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

# Core Constants
AES_BLOCK_LEN = 16
KEY_SIZE_AES = 16   # AES-128 requires 16 bytes
TAG_SIZE_HMAC = 32  # SHA-256 output size
IV_LENGTH = 16

# ==============================================================================
# Custom Exceptions
# ==============================================================================

class CryptoToolboxError(Exception):
    """Generic base class for crypto-related failures."""
    pass

class PaddingFormatError(CryptoToolboxError):
    """Raised when PKCS#7 padding is malformed."""
    pass

class AuthTagFailure(CryptoToolboxError):
    """Raised when HMAC validation fails."""
    pass

# ==============================================================================
# PKCS#7 Padding Logic
# ==============================================================================

def apply_pkcs7_padding(raw_buffer: bytes, debug: bool = False) -> bytes:
    """
    Adds PKCS#7 padding to ensure data aligns with the AES block size.
    """
    needed_padding = AES_BLOCK_LEN - (len(raw_buffer) % AES_BLOCK_LEN)
    pad_bytes = bytes([needed_padding]) * needed_padding
    result = raw_buffer + pad_bytes
    
    if debug:
        print(f"[PAD] Input: {len(raw_buffer)}B -> Output: {len(result)}B (Added 0x{needed_padding:02X})")
    
    return result

def strip_pkcs7_padding(padded_buffer: bytes, debug: bool = False) -> bytes:
    """
    Validates and removes PKCS#7 padding.
    Throws PaddingFormatError if the padding structure is compromised.
    """
    if not padded_buffer:
        raise PaddingFormatError("Cannot unpad empty buffer.")
    
    if len(padded_buffer) % AES_BLOCK_LEN != 0:
        raise PaddingFormatError("Buffer length must be a multiple of the block size.")
    
    expected_pad_len = padded_buffer[-1]
    
    if expected_pad_len < 1 or expected_pad_len > AES_BLOCK_LEN:
        raise PaddingFormatError(f"Illegal padding byte value: {expected_pad_len}")
    
    if expected_pad_len > len(padded_buffer):
        raise PaddingFormatError("Padding length indicates more data than available.")
    
    # Verify the suffix matches the PKCS#7 pattern
    for offset in range(1, expected_pad_len + 1):
        if padded_buffer[-offset] != expected_pad_len:
            raise PaddingFormatError("Padding bytes do not match expected pattern.")
    
    if debug:
        print(f"[UNPAD] Removed {expected_pad_len} bytes. Original size: {len(padded_buffer) - expected_pad_len}B")
    
    return padded_buffer[:-expected_pad_len]

# ==============================================================================
# AES-128-CBC Operations
# ==============================================================================

def perform_aes_encryption(secret_key: bytes, init_vector: bytes, plaintext: bytes, debug: bool = False) -> bytes:
    """
    Encrypts pre-padded data using AES-128 in CBC mode.
    """
    if len(secret_key) != KEY_SIZE_AES:
        raise CryptoToolboxError(f"Invalid key length: {len(secret_key)} bytes.")
    if len(init_vector) != IV_LENGTH:
        raise CryptoToolboxError("Invalid IV length.")
    if len(plaintext) % AES_BLOCK_LEN != 0:
        raise CryptoToolboxError("Data must be padded before encryption.")

    aes_engine = Cipher(algorithms.AES(secret_key), modes.CBC(init_vector), backend=default_backend())
    worker = aes_engine.encryptor()
    ciphertext = worker.update(plaintext) + worker.finalize()
    
    if debug:
        print(f"[AES-ENC] IV: {init_vector.hex()}")
        print(f"[AES-ENC] Ciphertext: {ciphertext.hex()[:64]}...")
    
    return ciphertext

def perform_aes_decryption(secret_key: bytes, init_vector: bytes, ciphertext: bytes, debug: bool = False) -> bytes:
    """
    Decrypts data using AES-128-CBC. Returns data with padding still attached.
    """
    if len(secret_key) != KEY_SIZE_AES:
        raise CryptoToolboxError("Invalid key length.")
    if len(init_vector) != IV_LENGTH:
        raise CryptoToolboxError("Invalid IV length.")
    if len(ciphertext) % AES_BLOCK_LEN != 0:
        raise CryptoToolboxError("Ciphertext is not block-aligned.")

    aes_engine = Cipher(algorithms.AES(secret_key), modes.CBC(init_vector), backend=default_backend())
    worker = aes_engine.decryptor()
    decrypted_raw = worker.update(ciphertext) + worker.finalize()
    
    if debug:
        print(f"[AES-DEC] Decryption successful (hex): {decrypted_raw.hex()[:64]}...")
    
    return decrypted_raw

# ==============================================================================
# Integrity & Authentication (HMAC)
# ==============================================================================

def calculate_hmac(mac_key: bytes, message: bytes, debug: bool = False) -> bytes:
    """Generates an HMAC-SHA256 signature for the given message."""
    auth_tag = hmac.new(mac_key, message, hashlib.sha256).digest()
    
    if debug:
        print(f"[HMAC-GEN] Tag: {auth_tag.hex()}")
    
    return auth_tag

def check_hmac_integrity(mac_key: bytes, message: bytes, provided_tag: bytes, debug: bool = False) -> bool:
    """Validates an HMAC using a constant-time comparison to prevent timing attacks."""
    actual_tag = calculate_hmac(mac_key, message, debug=False)
    is_valid = hmac.compare_digest(actual_tag, provided_tag)
    
    if debug:
        status_msg = "SUCCESS" if is_valid else "FAILED"
        print(f"[HMAC-VAL] Verification {status_msg}")
    
    return is_valid

# ==============================================================================
# Key Derivation & Evolution
# ==============================================================================

def generate_derived_key(base_secret: bytes, salt_context: str) -> bytes:
    """Creates a sub-key using SHA-256 and a context-specific string."""
    return hashlib.sha256(base_secret + salt_context.encode()).digest()

def setup_session_keys(master_secret: bytes, debug: bool = False) -> dict:
    """
    Initializes the four directional keys (Encryption/MAC for Client and Server).
    """
    key_map = {
        'c2s_enc': generate_derived_key(master_secret, "C2S-ENC")[:KEY_SIZE_AES],
        'c2s_mac': generate_derived_key(master_secret, "C2S-MAC"),
        's2c_enc': generate_derived_key(master_secret, "S2C-ENC")[:KEY_SIZE_AES],
        's2c_mac': generate_derived_key(master_secret, "S2C-MAC")
    }
    
    if debug:
        print(f"[KEY-INIT] Session keys derived from master secret.")
        
    return key_map

def ratchet_key(current_key: bytes, feedback_data: bytes) -> bytes:
    """Evolves a key state using SHA256(key || data)."""
    return hashlib.sha256(current_key + feedback_data).digest()

# ==============================================================================
# Utility Functions
# ==============================================================================

def get_secure_random(size: int) -> bytes:
    """Returns cryptographically strong random bytes."""
    return os.urandom(size)

def create_iv() -> bytes:
    """Produces a random 16-byte IV for CBC mode."""
    return get_secure_random(IV_LENGTH)

def create_nonce(size: int = 16) -> bytes:
    """Produces a random nonce for handshake or key evolution."""
    return get_secure_random(size)

# ==============================================================================
# Integrated Message Processing
# ==============================================================================

def secure_encrypt(enc_key: bytes, auth_key: bytes, body: bytes, 
                   meta_header: bytes, debug: bool = False) -> tuple:
    """
    Full pipeline: Pad -> IV -> Encrypt -> HMAC.
    Returns: (iv, ciphertext, hmac_tag)
    """
    if debug:
        print("\n" + "-"*30 + " OUTGOING SECURE PKT " + "-"*30)
        
    # 1. Padding
    aligned_body = apply_pkcs7_padding(body, debug=debug)
    
    # 2. Randomization
    iv = create_iv()
    
    # 3. Encryption
    ciphertext = perform_aes_encryption(enc_key, iv, aligned_body, debug=debug)
    
    # 4. Integrity (over header and ciphertext)
    signature_data = meta_header + ciphertext
    tag = calculate_hmac(auth_key, signature_data, debug=debug)
    
    return iv, ciphertext, tag

def secure_decrypt(enc_key: bytes, auth_key: bytes, iv: bytes, ciphertext: bytes,
                   meta_header: bytes, signature: bytes, debug: bool = False) -> bytes:
    """
    Full pipeline: Verify HMAC -> Decrypt -> Unpad.
    CRITICAL: HMAC must be checked BEFORE decryption to avoid side-channel leaks.
    """
    if debug:
        print("\n" + "-"*30 + " INCOMING SECURE PKT " + "-"*30)
    
    # 1. Integrity check (Verify-then-Decrypt)
    authenticated_data = meta_header + ciphertext
    if not check_hmac_integrity(auth_key, authenticated_data, signature, debug=debug):
        raise AuthTagFailure("Message integrity could not be verified.")
    
    # 2. Decryption
    decrypted_padded = perform_aes_decryption(enc_key, iv, ciphertext, debug=debug)
    
    # 3. Removal of padding
    original_payload = strip_pkcs7_padding(decrypted_padded, debug=debug)
    
    return original_payload