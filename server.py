"""
server.py
Refactored Secure Server:
- Manages synchronized communication rounds with multiple clients.
- Computes numeric aggregates from participating client data.
- Enforces session termination for timeouts or protocol violations.
"""

import socket
import threading
import time
import struct
from typing import Dict, Optional, Tuple
from dataclasses import dataclass

# Import from refactored modules
from crypto_utils import create_nonce, TAG_SIZE_HMAC
from protocol_fsm import (
    ConnectionState, SessionPhase, MsgType, MsgDirection,
    PACKET_HEADER_LEN, create_packet, process_packet, unpack_header, get_packet_info,
    pack_challenge_payload, pack_response_payload, pack_term_payload,
    unpack_hello, unpack_data,
    ProtocolViolation, SequenceError, PacketFormatError
)

# ==============================================================================
# Server Configuration
# ==============================================================================

@dataclass
class ServerSettings:
    """Consolidated server parameters."""
    address: str = '127.0.0.1'
    port_no: int = 6000          # Listening port for MITM/Attacker
    required_clients: int = 2    # Number of clients needed to start
    data_round_timeout: float = 30.0 
    handshake_grace_period: float = 70.0 
    debug_mode: bool = True

# ==============================================================================
# Client Session Management
# ==============================================================================

class ActiveUserSession:
    """Encapsulates the state and connection of a connected client."""
    
    def __init__(self, uid: int, master_secret: bytes, network_conn: socket.socket, 
                 remote_addr: Tuple[str, int], debug: bool = True):
        self.uid = uid
        self.connection = network_conn
        self.address = remote_addr
        self.debug = debug
        self.session_state = ConnectionState(user_id=uid, shared_secret=master_secret)
        
        # Round-specific buffers
        self.pending_value: Optional[float] = None
        self.last_cipher_block: bytes = b''
        self.last_nonce_used: bytes = b''
        
    def transmit(self, raw_bytes: bytes) -> bool:
        """Sends data through the active socket."""
        try:
            self.connection.sendall(raw_bytes)
            return True
        except Exception as err:
            print(f"[SRV-USER] Transmission failed for User {self.uid}: {err}")
            return False
    
    def receive_packet(self, wait_time: float = None) -> Optional[bytes]:
        """Reads a protocol packet from the stream."""
        try:
            if wait_time:
                self.connection.settimeout(wait_time)
            
            # 1. Fetch fixed-size header
            header_buffer = b''
            while len(header_buffer) < PACKET_HEADER_LEN:
                segment = self.connection.recv(PACKET_HEADER_LEN - len(header_buffer))
                if not segment: return None
                header_buffer += segment
            
            # 2. Fetch remaining payload (cipher + HMAC)
            tail_data = self.connection.recv(4096)
            if not tail_data: return None
            
            return header_buffer + tail_data
        except socket.timeout:
            return None
        except Exception as err:
            print(f"[SRV-USER] Reception error from User {self.uid}: {err}")
            return None
    
    def terminate(self):
        """Closes the network connection."""
        try:
            self.connection.close()
        except:
            pass

# ==============================================================================
# Central Server Engine
# ==============================================================================

class CentralSecureServer:
    """Core logic for the secure multi-client aggregator."""
    
    def __init__(self, settings: ServerSettings, master_keys: Dict[int, bytes]):
        self.settings = settings
        self.master_keys = master_keys
        self.active_sessions: Dict[int, ActiveUserSession] = {}
        self.listener: Optional[socket.socket] = None
        self.is_active = False
        self.session_lock = threading.Lock()
        
    def _broadcast_log(self, text: str):
        print(f"[SERVER-LOG] {text}")
    
    def boot(self):
        """Initializes the server and enters the handshake phase."""
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind((self.settings.address, self.settings.port_no))
        self.listener.listen(self.settings.required_clients)
        self.is_active = True
        
        self._broadcast_log(f"Service online at {self.settings.address}:{self.settings.port_no}")
        self._broadcast_log(f"Awaiting {self.settings.required_clients} participants...")
        
        start_time = time.time()
        handshake_pool = []
        
        while len(self.active_sessions) < self.settings.required_clients and self.is_active:
            if (time.time() - start_time) >= self.settings.handshake_grace_period:
                self._broadcast_log("Registration period expired.")
                break
            
            try:
                self.listener.settimeout(1.0)
                client_sock, client_addr = self.listener.accept()
                
                # Spawn concurrent handshake handler
                worker = threading.Thread(target=self._execute_handshake, args=(client_sock, client_addr))
                worker.start()
                handshake_pool.append(worker)
            except socket.timeout:
                continue

        for worker in handshake_pool:
            worker.join(timeout=2.0)
        
        if self.active_sessions:
            self._broadcast_log(f"Commencing rounds with {len(self.active_sessions)} users.")
            self._main_cycle()
        else:
            self._broadcast_log("No users joined. Powering down.")
        
        self.shutdown()

    def _execute_handshake(self, sock: socket.socket, addr: Tuple[str, int]):
        """Handles the initial Round 0 handshake for a new connection."""
        try:
            sock.settimeout(10.0)
            
            # 1. Read Raw Hello
            raw_pkt = b''
            while len(raw_pkt) < PACKET_HEADER_LEN:
                chunk = sock.recv(PACKET_HEADER_LEN - len(raw_pkt))
                if not chunk: return
                raw_pkt += chunk
            raw_pkt += sock.recv(4096)
            
            # 2. Identity Verification
            m_type, u_id, r_idx, m_dir, _ = unpack_header(raw_pkt)
            if m_type != MsgType.CLIENT_HELLO or u_id not in self.master_keys:
                sock.close()
                return

            with self.session_lock:
                if u_id in self.active_sessions:
                    sock.close()
                    return

            # 3. Secure Processing
            session = ActiveUserSession(u_id, self.master_keys[u_id], sock, addr, self.settings.debug_mode)
            _, _, payload, cipher, nonce = process_packet(
                raw_pkt, session.session_state.tx_enc, session.session_state.tx_mac,
                target_round=0, target_dir=MsgDirection.C2S, required_phase=SessionPhase.INITIALIZING,
                debug=self.settings.debug_mode
            )
            
            client_nonce, _ = unpack_hello(payload)
            
            # 4. Challenge Response
            srv_nonce = create_nonce()
            secret_challenge = create_nonce(32)
            challenge_body = pack_challenge_payload(srv_nonce, secret_challenge)
            
            resp_pkt, _, _ = create_packet(
                MsgType.SERVER_CHALLENGE, u_id, 0, MsgDirection.S2C, challenge_body,
                session.session_state.rx_enc, session.session_state.rx_mac, debug=self.settings.debug_mode
            )
            
            if session.transmit(resp_pkt):
                session.session_state.evolve_state(
                    c2s_cipher=cipher, c2s_salt=client_nonce,
                    s2c_raw=secret_challenge, s2c_code=struct.pack('!B', 0),
                    debug=self.settings.debug_mode
                )
                session.session_state.current_phase = SessionPhase.ESTABLISHED
                with self.session_lock:
                    self.active_sessions[u_id] = session
                self._broadcast_log(f"User {u_id} verified and active.")
                
        except Exception as e:
            self._broadcast_log(f"Handshake failure for {addr}: {e}")
            sock.close()

    def _main_cycle(self):
        """The primary loop for processing data rounds."""
        while self.is_active and self.active_sessions:
            current_r = next(iter(self.active_sessions.values())).session_state.round_idx
            self._broadcast_log(f"--- STARTING ROUND {current_r} ---")
            
            # Reset values for the new round
            for s in self.active_sessions.values(): s.pending_value = None
            
            # Gather inputs
            active_ids = self._collect_round_data(current_r)
            
            # Prune non-participants
            failed_users = [uid for uid in self.active_sessions if uid not in active_ids]
            for uid in failed_users:
                self._disconnect_user(uid, "Round synchronization timeout.")
            
            if not self.active_sessions: break
            
            # Calculate and distribute result
            values = [s.pending_value for s in self.active_sessions.values() if s.pending_value is not None]
            agg_result = f"{sum(values):.2f},{len(values)}" if values else "0.00,0"
            
            self._distribute_aggregate(agg_result, current_r)

    def _collect_round_data(self, target_round: int) -> set:
        """Parallel collection of client data packets."""
        responded = set()
        pool = []
        for uid, session in list(self.active_sessions.items()):
            t = threading.Thread(target=self._process_single_input, args=(session, target_round, responded))
            t.start()
            pool.append(t)
        
        deadline = time.time() + self.settings.data_round_timeout
        for t in pool:
            t.join(max(0, deadline - time.time()))
        return responded

    def _process_single_input(self, session: ActiveUserSession, target_r: int, success_set: set):
        """Validates and extracts data from a single client packet."""
        raw = session.receive_packet(self.settings.data_round_timeout)
        if not raw: return

        try:
            m_type, _, body, cipher, nonce = process_packet(
                raw, session.session_state.tx_enc, session.session_state.tx_mac,
                target_round=target_r, target_dir=MsgDirection.C2S,
                required_phase=SessionPhase.ESTABLISHED, debug=self.settings.debug_mode
            )
            
            if m_type == MsgType.TERMINATE:
                self._disconnect_user(session.uid, "User requested exit.")
                return
            
            _, val_str = unpack_data(body)
            session.pending_value = float(val_str)
            session.last_cipher_block = cipher
            session.last_nonce_used = nonce
            
            with self.session_lock:
                success_set.add(session.uid)
        except Exception as e:
            self._disconnect_user(session.uid, f"Protocol error: {e}")

    def _distribute_aggregate(self, result: str, round_no: int):
        """Sends the round result to all active participants."""
        for uid, session in list(self.active_sessions.items()):
            payload = pack_response_payload(0, result)
            try:
                pkt, _, _ = create_packet(
                    MsgType.SERVER_AGGR_RESPONSE, uid, round_no, MsgDirection.S2C, payload,
                    session.session_state.rx_enc, session.session_state.rx_mac, debug=self.settings.debug_mode
                )
                if session.transmit(pkt):
                    session.session_state.evolve_state(
                        c2s_cipher=session.last_cipher_block, c2s_salt=session.last_nonce_used,
                        s2c_raw=result.encode(), s2c_status=struct.pack('!B', 0),
                        debug=self.settings.debug_mode
                    )
                else:
                    self._disconnect_user(uid, "Link failure during result delivery.")
            except Exception as e:
                self._disconnect_user(uid, str(e))

    def _disconnect_user(self, uid: int, reason: str):
        """Removes a user and sends a final termination packet."""
        with self.session_lock:
            if uid not in self.active_sessions: return
            session = self.active_sessions.pop(uid)
            
            try:
                term_payload = pack_term_payload(reason)
                term_pkt, _, _ = create_packet(
                    MsgType.TERMINATE, uid, session.session_state.round_idx, MsgDirection.S2C,
                    term_payload, session.session_state.rx_enc, session.session_state.rx_mac, debug=False
                )
                session.transmit(term_pkt)
            except: pass
            
            session.terminate()
            self._broadcast_log(f"User {uid} removed: {reason}")

    def shutdown(self):
        """Stops the server and cleans up resources."""
        self.is_active = False
        with self.session_lock:
            for s in list(self.active_sessions.values()):
                s.terminate()
            self.active_sessions.clear()
        if self.listener:
            self.listener.close()
        self._broadcast_log("Server halted.")

# ==============================================================================
# Entry Point
# ==============================================================================

if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description='Secure Aggregator Server')
    parser.add_argument('--port', type=int, default=6000)
    parser.add_argument('--clients', type=int, default=2)
    parser.add_argument('--timeout', type=float, default=30.0)
    args = parser.parse_args()

    # Pre-shared Master Keys
    KEYS = {
        1: b'client_1_master_key_32_bytes_!!',
        2: b'client_2_master_key_32_bytes_!!',
        3: b'client_3_master_key_32_bytes_!!',
    }

    config = ServerSettings(port_no=args.port, required_clients=args.clients, data_round_timeout=args.timeout)
    srv = CentralSecureServer(config, KEYS)
    
    try:
        srv.boot()
    except KeyboardInterrupt:
        srv.shutdown()