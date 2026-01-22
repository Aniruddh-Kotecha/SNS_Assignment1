# Secure Multi-Client Communication Protocol

## Lab Assignment 1 - System and Network Security (CS5.470)

An interactive demonstration of a stateful, symmetric-key secure communication system with live MITM attack capabilities.

---

## System Overview

```
┌──────────┐ ┌──────────┐ ┌──────────┐
│ Client 1 │◄────────►│ │◄────────►│ │
└──────────┘ │ ATTACKER │ │ SERVER │
┌──────────┐ │ (MITM) │ │ │
│ Client 2 │◄────────►│ │◄────────►│ │
└──────────┘ └──────────┘ └──────────┘
   :7000 :7000 ──► :6000 :6000
```

**The attacker intercepts all communication**, enabling real-time attack demonstrations.

---

## Getting Started

Launch the system using 4 separate terminals:

### Terminal 1: Launch Server

```bash
python3 server.py --port 6000 --clients 2 --timeout 60
```

### Terminal 2: Launch MITM Attacker

```bash
python3 attacks.py --listen-port 7000 --server-port 6000
```

### Terminal 3: Launch First Client

```bash
python3 client.py --id 1 --port 7000
```

### Terminal 4: Launch Second Client

```bash
python3 client.py --id 2 --port 7000
```

---

## Project Structure

| Component         | Purpose                                                    |
| ----------------- | ---------------------------------------------------------- |
| `crypto_utils.py` | Cryptographic primitives (AES-CBC, HMAC-SHA256, PKCS#7)    |
| `protocol_fsm.py` | Protocol state machine, message formatting, key derivation |
| `server.py`       | Multi-client aggregation server                            |
| `client.py`       | Interactive client implementation                          |
| `attacks.py`      | MITM proxy with attack primitives                          |
| `README.md`       | Documentation (this file)                                  |
| `SECURITY.md`     | Threat model and security analysis                         |

---

## Client Interface

Available commands during operation:

```
send <value> - Submit a numeric value for the current round
quit - Terminate session and exit
```

Usage example:

```
[Client 1 | Round 1] > send 42.5
[Client 1 | Round 1] > send 100
[Client 1 | Round 2] > quit
```

---

## Attack Interface

When the attacker intercepts a message, select an action:

| Option | Action  | Effect                            |
| ------ | ------- | --------------------------------- |
| `f`    | Forward | Relay message unmodified          |
| `d`    | Drop    | Prevent message delivery          |
| `m`    | Modify  | Alter ciphertext/MAC/headers      |
| `r`    | Replay  | Retransmit a captured message     |
| `e`    | Reflect | Return message to original sender |

### Modification Menu

Selecting `m` presents these options:

```
[1] Flip bits in ciphertext
[2] Corrupt HMAC
[3] Change round number
[4] Change direction byte
[5] Cancel
```

---

## Cryptographic Visibility

The implementation provides detailed operation logging:

```
[ENCRYPT] Plaintext (24 bytes): 87aaaedcb1f63be424c8a1aa...
[PADDING] Padding added: 8 bytes (0x08)
[AES-ENC] Ciphertext: 21c0ebb2e5eeab8c88ce71f8...
[HMAC] Tag: 08f61c69f10822134032999d...
[DECRYPT] Verifying HMAC before decryption...
[HMAC-VERIFY] Result: VALID
[AES-DEC] Plaintext (padded): 87aaaedcb1f63be424c8a1aa...
[UNPADDING] Padding removed: 8 bytes
[KEY-EVOLUTION] Round 0 -> 1
[KEY-EVOLUTION] C2S_Enc: f473bd37... -> f0a7da40...
```

---

## Communication Flow

### Initial Handshake (Round 0)

```
Client     Attacker     Server
   │           │           │
   │── CLIENT_HELLO ────────>│
   │           │ [Action?] f │
   │           │── CLIENT_HELLO ─────────>│
   │           │           │
   │           │<── SERVER_CHALLENGE ─────│
   │           │ [Action?] f │
   │<── SERVER_CHALLENGE ────│           │
   │           │           │
   │ [Key evolution triggers, proceed to Round 1] │
```

### Round-Based Data Transfer (Round N)

```
Client     Attacker     Server
   │           │           │
   │── CLIENT_DATA ─────────>│
   │           │ [Action?] f │
   │           │── CLIENT_DATA ──────────>│
   │           │           │
   │           │ [Aggregation │
   │           │  wait period]           │
   │           │           │
   │           │<── SERVER_AGGR_RESP ─────│
   │           │ [Action?] f │
   │<── SERVER_AGGR_RESP ────│           │
   │           │           │
   │ [Key evolution triggers, proceed to Round N+1] │
```

---

## Demonstrated Attack Vectors

### 1. Replay Attack Scenario

1. Allow handshake to complete normally.
2. When `CLIENT_DATA` is intercepted, choose `f` to forward (message is captured).
3. In the subsequent round, intercept new `CLIENT_DATA` and choose `r`.
4. Select the previously captured message number.
5. **Outcome**: Server rejects due to round mismatch or MAC verification failure → SESSION TERMINATED.

### 2. Message Tampering

1. Intercept any message and choose `m`.
2. Select `[1] Flip bits in ciphertext`.
3. **Outcome**: HMAC verification fails at receiver → SESSION TERMINATED.

### 3. Message Suppression (Desynchronization)

1. When `SERVER_AGGR_RESPONSE` is intercepted, choose `d`.
2. Server evolves session keys, but client never receives confirmation.
3. Client transmits next round data using outdated keys.
4. **Outcome**: Server detects MAC mismatch → SESSION TERMINATED.

### 4. Reflection Attack

1. Intercept `CLIENT_DATA` and choose `e`.
2. Message is redirected back to the originating client.
3. **Outcome**: Direction field validation fails or MAC mismatch → SESSION TERMINATED.

---

## Security Enforcement

Sessions terminate immediately upon detecting:

| Violation Type           | Detection Mechanism              |
| ------------------------ | -------------------------------- |
| MAC verification failure | `verify_hmac()` returns False    |
| Round desynchronization  | Received round ≠ expected round  |
| Direction mismatch       | Message direction field invalid  |
| Client inactivity        | Data not received within timeout |
| Manual termination       | User issues `quit` command       |

Clients must establish a new session after termination.

---

## Default Parameters

| Parameter             | Default    |
| --------------------- | ---------- |
| Server listening port | 6000       |
| Attacker proxy port   | 7000       |
| Client count          | 2          |
| Round timeout         | 30 seconds |
| Authorized client IDs | 1, 2, 3    |

---

## CLI Arguments

### Server Configuration

```bash
python server.py --host HOST --port PORT --clients N --timeout SECS --quiet
```

### Attacker Configuration

```bash
python attacks.py --listen-host HOST --listen-port PORT --server-host HOST --server-port PORT
```

### Client Configuration

```bash
python client.py --host HOST --port PORT --id CLIENT_ID --quiet
```

---

## Development Team

- **Group ID**: 40
- **Contributors**: Aniruddh, Ramachandran, Bhautik

---
