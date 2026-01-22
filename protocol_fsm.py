"""
protocol_fsm.py
Refactored Protocol State Machine:
- Defines message structures and opcodes.
- Manages session lifecycle and security phases.
- Implements directional key ratcheting (evolution).
"""

import struct
from enum import IntEnum
from dataclasses import dataclass, field
from typing import Tuple, Optional

# Import primitives from our refactored crypto_utils
from crypto_utils import (
    setup_session_keys,
    ratchet_key,
    secure_encrypt,
    secure_decrypt,
    calculate_hmac,
    create_nonce,
    AuthTagFailure,
    PaddingFormatError,
    CryptoToolboxError,
    KEY_SIZE_AES,
    TAG_SIZE_HMAC,
    IV_LENGTH
)

# ==============================================================================
# Protocol Definitions
# ==============================================================================

class MsgType(IntEnum):
    """Opcodes for protocol operations."""
    CLIENT_HELLO = 10
    SERVER_CHALLENGE = 20
    CLIENT_DATA = 30
    SERVER_AGGR_RESPONSE = 40
    TERMINATE = 60

class MsgDirection(IntEnum):
    """Directional indicators for reflection prevention."""
    C2S = 0  # Client to Server
    S2C = 1  # Server to Client

class SessionPhase(IntEnum):
    """High-level connection states."""
    INITIALIZING = 1
    ESTABLISHED = 2
    CLOSED = 3

# Valid operations mapping for state enforcement
# Format: {Phase: {Direction: [allowed_types]}}
ALLOWED_OPERATIONS = {
    SessionPhase.INITIALIZING: {
        MsgDirection.C2S: [MsgType.CLIENT_HELLO, MsgType.TERMINATE],
        MsgDirection.S2C: [MsgType.SERVER_CHALLENGE, MsgType.TERMINATE],
    },
    SessionPhase.ESTABLISHED: {
        MsgDirection.C2S: [MsgType.CLIENT_DATA, MsgType.TERMINATE],
        MsgDirection.S2C: [MsgType.SERVER_AGGR_RESPONSE, MsgType.TERMINATE],
    },
    SessionPhase.CLOSED: {
        MsgDirection.C2S: [],
        MsgDirection.S2C: [],
    },
}

# Header Format: Type(1B) + ID(1B) + Round(4B) + Direction(1B) + IV(16B)
# Total Size: 23 Bytes
PACKET_HEADER_LEN = 1 + 1 + 4 + 1 + IV_LENGTH

# ==============================================================================
# Protocol Exceptions
# ==============================================================================

class ProtocolViolation(Exception):
    """Base exception for protocol-level errors."""
    pass

class PacketFormatError(ProtocolViolation):
    """Raised when a message structure is invalid."""
    pass

class SequenceError(ProtocolViolation):
    """Raised when a round number mismatch is detected."""
    pass

class IllegalOperationError(ProtocolViolation):
    """Raised when an opcode is invalid for the current phase."""
    pass

class RoutingError(ProtocolViolation):
    """Raised when a message is received from the wrong direction."""
    pass

# ==============================================================================
# Connection State Manager
# ==============================================================================

@dataclass
class ConnectionState:
    """
    Tracks the cryptographic and operational state of a single session.
    """
    user_id: int
    shared_secret: bytes
    current_phase: SessionPhase = SessionPhase.INITIALIZING
    round_idx: int = 0
    
    # Active session keys
    tx_enc: bytes = field(default=b'', repr=False)
    tx_mac: bytes = field(default=b'', repr=False)
    rx_enc: bytes = field(default=b'', repr=False)
    rx_mac: bytes = field(default=b'', repr=False)
    
    def __post_init__(self):
        if not 0 <= self.user_id <= 255:
            raise ValueError("User ID must fit in a single byte (0-255).")
        self._refresh_keys()
    
    def _refresh_keys(self, debug: bool = False):
        """Generates fresh session keys from the master shared secret."""
        derived = setup_session_keys(self.shared_secret, debug=debug)
        self.tx_enc = derived['c2s_enc']
        self.tx_mac = derived['c2s_mac']
        self.rx_enc = derived['s2c_enc']
        self.rx_mac = derived['s2c_mac']
    
    def reset_session(self, debug: bool = False):
        """Restores session to the handshake phase."""
        self.current_phase = SessionPhase.INITIALIZING
        self.round_idx = 0
        self._refresh_keys(debug=debug)
        if debug:
            print("[STATE] Session reset to INITIALIZING.")

    def evolve_state(self, c2s_cipher: bytes, c2s_salt: bytes,
                    s2c_raw: bytes, s2c_code: bytes, debug: bool = False):
        """
        Advances the session round and ratchets all keys forward.
        """
        # Key evolution logic matches specific formula for C2S/S2C separation
        self.tx_enc = ratchet_key(self.tx_enc, c2s_cipher)[:KEY_SIZE_AES]
        self.tx_mac = ratchet_key(self.tx_mac, c2s_salt)
        self.rx_enc = ratchet_key(self.rx_enc, s2c_raw)[:KEY_SIZE_AES]
        self.rx_mac = ratchet_key(self.rx_mac, s2c_code)
        
        self.round_idx += 1
        
        if debug:
            print(f"[RATCHET] Round {self.round_idx-1} -> {self.round_idx}. Keys evolved.")

# ==============================================================================
# Packet Construction
# ==============================================================================

def serialize_header(m_type: MsgType, u_id: int, r_idx: int, 
                     m_dir: MsgDirection, iv_bytes: bytes) -> bytes:
    """Constructs the 23-byte binary packet header."""
    return struct.pack('!BBIB', m_type, u_id, r_idx, m_dir) + iv_bytes

def create_packet(m_type: MsgType, u_id: int, r_idx: int,
                  m_dir: MsgDirection, body: bytes,
                  e_key: bytes, a_key: bytes, debug: bool = False) -> Tuple[bytes, bytes, bytes]:
    """
    Encrypts a payload and wraps it in a signed protocol packet.
    Returns: (full_packet, ciphertext, nonce)
    """
    if debug:
        print(f"[SEND] Type: {m_type.name}, Round: {r_idx}, Dir: {m_dir.name}")
    
    # Nonce is derived from the start of the payload for tracking
    tracking_nonce = body[:16] if len(body) >= 16 else body
    
    # Encrypt (header prefix excludes IV temporarily for secure_encrypt logic)
    header_prefix = struct.pack('!BBIB', m_type, u_id, r_idx, m_dir)
    iv, cipher, _ = secure_encrypt(e_key, a_key, body, header_prefix, debug=debug)
    
    # Finalize header with IV and assemble packet
    full_header = serialize_header(m_type, u_id, r_idx, m_dir, iv)
    hmac_val = calculate_hmac(a_key, full_header + cipher, debug=debug)
    
    return full_header + cipher + hmac_val, cipher, tracking_nonce

# ==============================================================================
# Packet Interpretation
# ==============================================================================

def unpack_header(raw_data: bytes) -> Tuple[MsgType, int, int, MsgDirection, bytes]:
    """Extracts fields from the packet header."""
    if len(raw_data) < PACKET_HEADER_LEN:
        raise PacketFormatError("Packet header is truncated.")
    
    m_type_val, u_id, r_idx, m_dir_val = struct.unpack('!BBIB', raw_data[:7])
    iv_field = raw_data[7:PACKET_HEADER_LEN]
    
    try:
        m_type = MsgType(m_type_val)
        m_dir = MsgDirection(m_dir_val)
    except ValueError as e:
        raise PacketFormatError(f"Invalid header values: {e}")
    
    return m_type, u_id, r_idx, m_dir, iv_field

def process_packet(raw_data: bytes, e_key: bytes, a_key: bytes,
                   target_round: int, target_dir: MsgDirection,
                   required_phase: SessionPhase = None,
                   debug: bool = False) -> Tuple[MsgType, int, bytes, bytes, bytes]:
    """
    Validates, decrypts, and parses an incoming message.
    """
    if len(raw_data) < PACKET_HEADER_LEN + TAG_SIZE_HMAC:
        raise PacketFormatError("Packet is too small to contain valid header and HMAC.")
    
    # 1. Header Analysis
    msg_type, user_id, round_no, direction, iv = unpack_header(raw_data)
    
    if debug:
        print(f"[RECV] Type: {msg_type.name}, Round: {round_no}, Dir: {direction.name}")
    
    # 2. Protocol Validation
    if round_no != target_round:
        raise SequenceError(f"Round mismatch. Target: {target_round}, Actual: {round_no}")
    
    if direction != target_dir:
        raise RoutingError(f"Direction mismatch. Expected: {target_dir.name}, Got: {direction.name}")
    
    if required_phase is not None:
        valid_ops = ALLOWED_OPERATIONS.get(required_phase, {}).get(direction, [])
        if msg_type not in valid_ops:
            raise IllegalOperationError(f"{msg_type.name} is not permitted in {required_phase.name} phase.")

    # 3. Cryptographic Validation & Decryption
    header_part = raw_data[:PACKET_HEADER_LEN]
    tag_part = raw_data[-TAG_SIZE_HMAC:]
    cipher_part = raw_data[PACKET_HEADER_LEN:-TAG_SIZE_HMAC]
    
    if not cipher_part:
        raise PacketFormatError("Ciphertext payload is missing.")
    
    try:
        payload = secure_decrypt(e_key, a_key, iv, cipher_part, header_part, tag_part, debug=debug)
    except (AuthTagFailure, PaddingFormatError) as e:
        raise PacketFormatError(f"Crypto failure: {e}")
    
    nonce_val = payload[:16] if len(payload) >= 16 else payload
    
    return msg_type, user_id, payload, cipher_part, nonce_val

# ==============================================================================
# Payload Construction Helpers
# ==============================================================================

def pack_hello_payload(nonce: bytes = None, ts: int = None) -> bytes:
    """Builds CLIENT_HELLO content."""
    import time
    return (nonce or create_nonce()) + struct.pack('!Q', ts or int(time.time()))

def pack_challenge_payload(nonce: bytes = None, secret: bytes = None) -> bytes:
    """Builds SERVER_CHALLENGE content."""
    return (nonce or create_nonce()) + (secret or create_nonce(32))

def pack_data_payload(nonce: bytes = None, text: str = "") -> bytes:
    """Builds CLIENT_DATA content."""
    return (nonce or create_nonce()) + text.encode('utf-8')

def pack_response_payload(code: int, result_str: str) -> bytes:
    """Builds SERVER_AGGR_RESPONSE content."""
    return struct.pack('!B', code) + result_str.encode('utf-8')

def pack_term_payload(reason: str) -> bytes:
    """Builds TERMINATE content."""
    return reason.encode('utf-8')

# ==============================================================================
# Payload Parsing Helpers
# ==============================================================================

def unpack_hello(body: bytes) -> Tuple[bytes, int]:
    if len(body) < 24: raise PacketFormatError("Hello body too short.")
    return body[:16], struct.unpack('!Q', body[16:24])[0]

def unpack_challenge(body: bytes) -> Tuple[bytes, bytes]:
    if len(body) < 16: raise PacketFormatError("Challenge body too short.")
    return body[:16], body[16:]

def unpack_data(body: bytes) -> Tuple[bytes, str]:
    if len(body) < 16: raise PacketFormatError("Data body too short.")
    return body[:16], body[16:].decode('utf-8')

def unpack_response(body: bytes) -> Tuple[int, str]:
    if len(body) < 1: raise PacketFormatError("Response body too short.")
    return body[0], body[1:].decode('utf-8')

def unpack_term(body: bytes) -> str:
    return body.decode('utf-8', errors='replace')

# ==============================================================================
# Informational Helpers
# ==============================================================================

def get_packet_info(raw_data: bytes) -> str:
    """Provides a safe summary of a packet without decrypting it."""
    try:
        p_type, u_id, r_idx, p_dir, _ = unpack_header(raw_data)
        return f"{p_type.name} | User {u_id} | Round {r_idx} | {p_dir.name} | {len(raw_data)} bytes"
    except Exception:
        return f"Malformed message ({len(raw_data)} bytes)"