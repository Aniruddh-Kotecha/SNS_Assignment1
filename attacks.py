"""
attacks.py
Refactored Interactive Man-in-the-Middle (MITM) Proxy:
- Intercepts all traffic between clients and the central server.
- Provides an interactive console for manual packet manipulation.
- Supports five attack vectors: Forward, Drop, Modify, Replay, and Reflect.
"""

import socket
import threading
import struct
import queue
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass

# Import from refactored modules
from crypto_utils import TAG_SIZE_HMAC
from protocol_fsm import (
    PACKET_HEADER_LEN, unpack_header, get_packet_info, MsgType, MsgDirection
)

# ==============================================================================
# Proxy Configuration
# ==============================================================================

@dataclass
class ProxySettings:
    """Settings for the intercepting proxy."""
    local_host: str = '127.0.0.1'
    local_port: int = 7000       # Entry point for clients
    remote_host: str = '127.0.0.1'
    remote_port: int = 6000      # Target server address

@dataclass
class InterceptedPacket:
    """A packet held in the proxy queue awaiting attacker action."""
    label: str                   # e.g., "Client -> Server"
    sender_id: int               
    raw_payload: bytes           
    origin_handler: 'SessionBridge'

# ==============================================================================
# Attack Storage & Manipulation
# ==============================================================================

class ArchiveStore:
    """Maintains a history of intercepted packets for replay attacks."""
    
    def __init__(self):
        self.history: List[Tuple[str, int, bytes]] = []
        self._lock = threading.Lock()
    
    def record(self, label: str, uid: int, data: bytes):
        """Saves a packet to the archive."""
        with self._lock:
            self.history.append((label, uid, data))
            print(f"    [ARCHIVED] Entry #{len(self.history)}")
    
    def show_all(self):
        """Prints the list of stored packets to the console."""
        with self._lock:
            if not self.history:
                print("    Archive is empty.")
                return
            print("\n    --- PACKET ARCHIVE ---")
            for i, (label, uid, data) in enumerate(self.history, 1):
                print(f"    [{i}] {label} (User {uid}): {get_packet_info(data)}")
            print("    ----------------------")
    
    def retrieve(self, idx: int) -> Optional[bytes]:
        """Fetches a packet by its archive index."""
        with self._lock:
            if 1 <= idx <= len(self.history):
                return self.history[idx - 1][2]
            return None

def apply_manual_tamper(original_data: bytes) -> bytes:
    """Provides a sub-menu for modifying packet fields manually."""
    print("\n    TAMPER MENU:")
    print("    [1] Bit-flip ciphertext")
    print("    [2] Corrupt Auth Tag (HMAC)")
    print("    [3] Increment Round Number")
    print("    [4] Toggle Direction Bit")
    print("    [5] Cancel")
    
    choice = input("    Select: ").strip()
    mutable_bytes = bytearray(original_data)
    
    if choice == '1':
        # Target the ciphertext area (between header and HMAC)
        if len(mutable_bytes) > PACKET_HEADER_LEN + TAG_SIZE_HMAC:
            mutable_bytes[PACKET_HEADER_LEN] ^= 0xFF
            print("    Result: Ciphertext modified.")
        return bytes(mutable_bytes)
    
    elif choice == '2':
        # Target the final byte of the HMAC
        mutable_bytes[-1] ^= 0xFF
        print("    Result: HMAC corrupted.")
        return bytes(mutable_bytes)
    
    elif choice == '3':
        # Target the Round Number field (Header bytes 2-5)
        r_val = struct.unpack('!I', mutable_bytes[2:6])[0]
        mutable_bytes[2:6] = struct.pack('!I', r_val + 1)
        print(f"    Result: Round {r_val} -> {r_val + 1}")
        return bytes(mutable_bytes)
    
    elif choice == '4':
        # Target the Direction field (Header byte 6)
        mutable_bytes[6] ^= 1
        print("    Result: Direction bit toggled.")
        return bytes(mutable_bytes)
    
    return original_data

# ==============================================================================
# MITM Connection Handler
# ==============================================================================

class SessionBridge:
    """Manages the dual-socket bridge for a single client session."""
    
    def __init__(self, client_sock: socket.socket, addr: Tuple[str, int],
                 cfg: ProxySettings, work_queue: queue.Queue, store: ArchiveStore):
        self.client_sock = client_sock
        self.remote_addr = addr
        self.cfg = cfg
        self.work_queue = work_queue
        self.store = store
        self.server_sock: Optional[socket.socket] = None
        self.active_uid: Optional[int] = None
        self.is_running = False
    
    def _establish_upstream(self) -> bool:
        """Connects to the actual destination server."""
        try:
            self.server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_sock.connect((self.cfg.remote_host, self.cfg.remote_port))
            return True
        except Exception as e:
            print(f"[BRIDGE] Failed to reach server: {e}")
            return False
    
    def _read_from(self, source: socket.socket) -> Optional[bytes]:
        """Generic read for protocol packets from either side of the bridge."""
        try:
            source.settimeout(0.5)
            buf = source.recv(PACKET_HEADER_LEN)
            if len(buf) < PACKET_HEADER_LEN: return None
            buf += source.recv(4096)
            return buf if buf else None
        except:
            return None

    def dispatch(self):
        """Main loop: listens for traffic and enqueues it for the attacker."""
        if not self._establish_upstream():
            self.client_sock.close()
            return
        
        self.is_running = True
        while self.is_running:
            # Client -> Proxy -> Server
            c_data = self._read_from(self.client_sock)
            if c_data:
                try: _, uid, _, _, _ = unpack_header(c_data); self.active_uid = uid
                except: uid = self.active_uid or 0
                self.work_queue.put(InterceptedPacket("C -> S", uid, c_data, self))

            # Server -> Proxy -> Client
            s_data = self._read_from(self.server_sock)
            if s_data:
                try: _, uid, _, _, _ = unpack_header(s_data); self.active_uid = uid
                except: uid = self.active_uid or 0
                self.work_queue.put(InterceptedPacket("S -> C", uid, s_data, self))
        
        self.shutdown()

    def shutdown(self):
        self.is_running = False
        self.client_sock.close()
        if self.server_sock: self.server_sock.close()

# ==============================================================================
# Attacker Interface Engine
# ==============================================================================

class AttackManager:
    """The central MITM proxy engine and interactive controller."""
    
    def __init__(self, cfg: ProxySettings):
        self.cfg = cfg
        self.listener: Optional[socket.socket] = None
        self.is_active = False
        self.archive = ArchiveStore()
        self.pending_queue: queue.Queue = queue.Queue()
        self.active_bridges: List[SessionBridge] = []
    
    def _process_intercepts(self):
        """Background thread: handles the interactive attack console."""
        while self.is_active:
            try:
                pkt = self.pending_queue.get(timeout=0.5)
                self._handle_interaction(pkt)
                self.pending_queue.task_done()
            except queue.Empty:
                continue

    def _handle_interaction(self, pkt: InterceptedPacket):
        """Displays packet info and waits for attacker commands."""
        print(f"\n{'='*50}\n[INTERCEPT] {pkt.label} (Queue Size: {self.pending_queue.qsize()})")
        print(f"Info: {get_packet_info(pkt.raw_payload)}\n{'='*50}")
        print("Options: [f]orward, [d]rop, [m]odify, [r]eplay, [e]flect")
        
        while True:
            cmd = input("Command: ").strip().lower()
            
            if cmd == 'f':
                self.archive.record(pkt.label, pkt.sender_id, pkt.raw_payload)
                self._route(pkt, pkt.raw_payload)
                return
            elif cmd == 'd':
                self.archive.record(pkt.label, pkt.sender_id, pkt.raw_payload)
                print("    -> Packet dropped.")
                return
            elif cmd == 'm':
                tampered = apply_manual_tamper(pkt.raw_payload)
                self.archive.record(pkt.label, pkt.sender_id, pkt.raw_payload)
                self._route(pkt, tampered)
                return
            elif cmd == 'r':
                self.archive.show_all()
                try:
                    choice = int(input("    Replay Index: ").strip())
                    old_data = self.archive.retrieve(choice)
                    if old_data:
                        self.archive.record(pkt.label, pkt.sender_id, pkt.raw_payload)
                        self._route(pkt, old_data)
                        return
                except: print("    Invalid choice.")
            elif cmd == 'e':
                self.archive.record(pkt.label, pkt.sender_id, pkt.raw_payload)
                self._route(pkt, pkt.raw_payload, reflect=True)
                return

    def _route(self, pkt: InterceptedPacket, data: bytes, reflect: bool = False):
        """Sends data to the appropriate socket based on logic (forward or reflect)."""
        bridge = pkt.origin_handler
        is_c2s = (pkt.label == "C -> S")
        
        if reflect:
            print("    -> Reflecting to sender.")
            if is_c2s: bridge.client_sock.sendall(data)
            else: bridge.server_sock.sendall(data)
        else:
            print("    -> Forwarding to destination.")
            if is_c2s: bridge.server_sock.sendall(data)
            else: bridge.client_sock.sendall(data)

    def start(self):
        """Boots the proxy and starts listening for connections."""
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind((self.cfg.local_host, self.cfg.local_port))
        self.listener.listen(5)
        self.is_active = True
        
        print(f"MITM Proxy listening on port {self.cfg.local_port}...")
        
        # Start interactive control thread
        threading.Thread(target=self._process_intercepts, daemon=True).start()
        
        while self.is_active:
            try:
                self.listener.settimeout(1.0)
                sock, addr = self.listener.accept()
                bridge = SessionBridge(sock, addr, self.cfg, self.pending_queue, self.archive)
                self.active_bridges.append(bridge)
                threading.Thread(target=bridge.dispatch, daemon=True).start()
            except socket.timeout:
                continue

    def stop(self):
        self.is_active = False
        for b in self.active_bridges: b.shutdown()
        if self.listener: self.listener.close()

if __name__ == '__main__':
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument('--lport', type=int, default=7000)
    p.add_argument('--rport', type=int, default=6000)
    args = p.parse_args()
    
    attacker = AttackManager(ProxySettings(local_port=args.lport, remote_port=args.rport))
    try: attacker.start()
    except KeyboardInterrupt: attacker.stop()