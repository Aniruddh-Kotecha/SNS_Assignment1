"""
client.py
Refactored Secure Client:
- Provides an interactive interface for numeric data submission.
- Implements a stateful handshake and key-ratcheting protocol.
- Connects to the server via a Man-in-the-Middle (MITM) proxy.
"""

import socket
import struct
import time
from typing import Optional, Tuple
from dataclasses import dataclass

# Import from refactored modules
from crypto_utils import create_nonce, TAG_SIZE_HMAC
from protocol_fsm import (
    ConnectionState, SessionPhase, MsgType, MsgDirection,
    PACKET_HEADER_LEN, create_packet, process_packet, get_packet_info,
    pack_hello_payload, pack_data_payload, pack_term_payload,
    unpack_challenge, unpack_response, unpack_term,
    ProtocolViolation
)

# ==============================================================================
# Client Configuration
# ==============================================================================

@dataclass  
class UserClientConfig:
    """Consolidated client connectivity and identity settings."""
    proxy_host: str = '127.0.0.1'
    proxy_port: int = 7000      # Connects to Attacker/Proxy
    user_id: int = 1
    master_secret: bytes = b'client_1_master_key_32_bytes_!!'
    debug: bool = True

# ==============================================================================
# Secure Client Implementation
# ==============================================================================

class SecureUserClient:
    """Handles the lifecycle of a secure session from the client side."""
    
    def __init__(self, settings: UserClientConfig):
        self.settings = settings
        self.sock: Optional[socket.socket] = None
        self.state = ConnectionState(
            user_id=settings.user_id,
            shared_secret=settings.master_secret
        )
        self.is_connected = False
        
        # Tracking for key evolution synchronization
        self.cached_cipher: bytes = b''
        self.cached_nonce: bytes = b''
    
    def _display_log(self, text: str):
        print(f"[CLIENT-{self.settings.user_id}] {text}")
    
    def establish_connection(self) -> bool:
        """Initializes the TCP connection to the proxy/server."""
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.connect((self.settings.proxy_host, self.settings.proxy_port))
            self.is_connected = True
            self._display_log(f"Connected to proxy at {self.settings.proxy_host}:{self.settings.proxy_port}")
            return True
        except Exception as err:
            self._display_log(f"Link establishment failed: {err}")
            return False
    
    def close_connection(self):
        """Safely shuts down the active socket."""
        if self.sock:
            try:
                self.sock.close()
            except:
                pass
        self.is_connected = False
        self._display_log("Connection terminated.")
    
    def _send_raw(self, data: bytes) -> bool:
        """Transmits raw binary data over the socket."""
        try:
            self.sock.sendall(data)
            return True
        except Exception as err:
            self._display_log(f"Socket send error: {err}")
            return False
    
    def _receive_raw(self, wait_limit: float = 120.0) -> Optional[bytes]:
        """Reads a full protocol packet from the stream with a timeout."""
        try:
            self.sock.settimeout(wait_limit)
            
            # 1. Fetch the fixed-size header
            head_buf = b''
            while len(head_buf) < PACKET_HEADER_LEN:
                chunk = self.sock.recv(PACKET_HEADER_LEN - len(head_buf))
                if not chunk: return None
                head_buf += chunk
            
            # 2. Fetch the variable tail (Ciphertext + HMAC)
            tail_buf = self.sock.recv(4096)
            if not tail_buf: return None
            
            return head_buf + tail_buf
        except socket.timeout:
            self._display_log("Reception timed out.")
            return None
        except Exception as err:
            self._display_log(f"Socket receive error: {err}")
            return None
    
    def run_handshake(self) -> bool:
        """Executes the Round 0 security handshake with the server."""
        self._display_log("\n" + "*"*40 + "\nHANDSHAKE INITIATED\n" + "*"*40)
        
        # 1. Prepare and send CLIENT_HELLO
        nonce_val = create_nonce()
        hello_body = pack_hello_payload(nonce_val)
        
        pkt, cipher, nonce = create_packet(
            MsgType.CLIENT_HELLO, self.settings.user_id, 0, MsgDirection.C2S,
            hello_body, self.state.tx_enc, self.state.tx_mac, debug=self.settings.debug
        )
        
        self.cached_cipher = cipher
        self.cached_nonce = nonce_val
        
        if not self._send_raw(pkt): return False
        self._display_log(f"CLIENT_HELLO dispatched ({len(pkt)} bytes).")
        
        # 2. Receive and process SERVER_CHALLENGE
        raw_resp = self._receive_raw()
        if not raw_resp: return False
        
        self._display_log(f"Response Inbound: {get_packet_info(raw_resp)}")
        
        try:
            m_type, _, body, _, _ = process_packet(
                raw_resp, self.state.rx_enc, self.state.rx_mac,
                target_round=0, target_dir=MsgDirection.S2C,
                required_phase=SessionPhase.INITIALIZING, debug=self.settings.debug
            )
            
            if m_type == MsgType.TERMINATE:
                self._display_log("Handshake aborted by server.")
                return False
            
            srv_nonce, challenge = unpack_challenge(body)
            
            # 3. Synchronize keys
            self.state.evolve_state(
                c2s_cipher=self.cached_cipher, c2s_salt=self.cached_nonce,
                s2c_raw=challenge, s2c_code=struct.pack('!B', 0),
                debug=self.settings.debug
            )
            self.state.current_phase = SessionPhase.ESTABLISHED
            
            self._display_log(f"Handshake successful. Round {self.state.round_idx} active.")
            return True
        except ProtocolViolation as err:
            self._display_log(f"Handshake validation failed: {err}")
            return False
    
    def submit_data(self, val_str: str) -> Optional[Tuple[float, int]]:
        """Sends numeric data and receives the resulting aggregate from the server."""
        if self.state.current_phase != SessionPhase.ESTABLISHED:
            self._display_log("Cannot send data: session not established.")
            return None
        
        cur_round = self.state.round_idx
        self._display_log(f"\nROUND {cur_round}: SUBMITTING DATA")
        
        # 1. Dispatch CLIENT_DATA
        nonce_val = create_nonce()
        data_body = pack_data_payload(nonce_val, val_str)
        
        pkt, cipher, nonce = create_packet(
            MsgType.CLIENT_DATA, self.settings.user_id, cur_round, MsgDirection.C2S,
            data_body, self.state.tx_enc, self.state.tx_mac, debug=self.settings.debug
        )
        
        self.cached_cipher = cipher
        self.cached_nonce = nonce_val
        
        if not self._send_raw(pkt): return None
        
        # 2. Receive SERVER_AGGR_RESPONSE
        raw_resp = self._receive_raw()
        if not raw_resp: return None
        
        try:
            m_type, _, body, _, _ = process_packet(
                raw_resp, self.state.rx_enc, self.state.rx_mac,
                target_round=cur_round, target_dir=MsgDirection.S2C,
                required_phase=SessionPhase.ESTABLISHED, debug=self.settings.debug
            )
            
            if m_type == MsgType.TERMINATE:
                reason = unpack_term(body)
                self._display_log(f"Session terminated by server: {reason}")
                self.state.current_phase = SessionPhase.CLOSED
                return None
            
            # 3. Parse and Evolve
            status, agg_str = unpack_response(body)
            try:
                total, count = map(float, agg_str.split(','))
                count = int(count)
            except:
                total, count = 0.0, 0
            
            self.state.evolve_state(
                c2s_cipher=self.cached_cipher, c2s_salt=self.cached_nonce,
                s2c_raw=agg_str.encode(), s2c_status=struct.pack('!B', status),
                debug=self.settings.debug
            )
            
            return total, count
        except ProtocolViolation as err:
            self._display_log(f"Protocol error: {err}")
            self.state.current_phase = SessionPhase.CLOSED
            return None
    
    def quit_session(self, reason: str = "User exit"):
        """Notifies the server of intent to disconnect."""
        if not self.is_connected: return
        
        try:
            payload = pack_term_payload(reason)
            pkt, _, _ = create_packet(
                MsgType.TERMINATE, self.settings.user_id, self.state.round_idx, MsgDirection.C2S,
                payload, self.state.tx_enc, self.state.tx_mac, debug=False
            )
            self._send_raw(pkt)
        except: pass
        
        self.state.current_phase = SessionPhase.CLOSED

    def interactive_shell(self):
        """Runs the main command loop for user interaction."""
        print("\n" + "="*50 + f"\nSECURE CLIENT {self.settings.user_id} ACTIVE\n" + "="*50)
        print("Commands:\n  send <val>  - Upload a number\n  quit        - Close session\n")
        
        if not self.establish_connection(): return
        if not self.run_handshake():
            self.close_connection()
            return
        
        while self.is_connected and self.state.current_phase == SessionPhase.ESTABLISHED:
            try:
                line = input(f"[User {self.settings.user_id} | R-{self.state.round_idx}] > ").strip()
                if not line: continue
                
                parts = line.split(maxsplit=1)
                cmd = parts[0].lower()
                
                if cmd == 'send' and len(parts) == 2:
                    res = self.submit_data(parts[1])
                    if res:
                        print(f">>> Result: {res[0]:.2f} aggregated from {res[1]} inputs.")
                    else:
                        break
                elif cmd == 'quit':
                    self.quit_session()
                    break
                else:
                    print("Usage: send <numeric_value> or quit")
            except (KeyboardInterrupt, EOFError):
                self.quit_session("Interrupt received.")
                break
        
        self.close_connection()

# ==============================================================================
# Entry Point
# ==============================================================================

if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description='Secure Interactive Client')
    parser.add_argument('--port', type=int, default=7000)
    parser.add_argument('--id', type=int, required=True)
    args = parser.parse_args()
    
    KEYS = {
        1: b'client_1_master_key_32_bytes_!!',
        2: b'client_2_master_key_32_bytes_!!',
        3: b'client_3_master_key_32_bytes_!!',
    }
    
    if args.id not in KEYS:
        print("Invalid ID. Use 1, 2, or 3.")
    else:
        cfg = UserClientConfig(proxy_port=args.port, user_id=args.id, master_secret=KEYS[args.id])
        client = SecureUserClient(cfg)
        client.interactive_shell()