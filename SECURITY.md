# Security Analysis

## Secure Multi-Client Communication Protocol

This document examines the security guarantees provided by our protocol implementation and illustrates defense mechanisms against common attack vectors.

---

## 1. Adversary Model

### Attack Surface

The adversary (operating as MITM proxy) possesses:

| Capability        | Effect                                         | Implementation                      |
| ----------------- | ---------------------------------------------- | ----------------------------------- |
| **Eavesdropping** | Monitor all encrypted communications           | All traffic routed through attacker |
| **Replay**        | Retransmit previously captured messages        | `[r]` Replay action                 |
| **Tampering**     | Modify ciphertext, MAC values, message headers | `[m]` Modify action                 |
| **Suppression**   | Block message delivery                         | `[d]` Drop action                   |
| **Resequencing**  | Alter message delivery order                   | `[d]` + `[r]` combined              |
| **Reflection**    | Redirect message to originator                 | `[e]` Reflect action                |

### Adversary Constraints

The adversary **cannot**:

- Decrypt AES-128 ciphertext (computationally prohibitive)
- Generate valid HMAC-SHA256 tags without possession of MAC keys
- Obtain pre-shared master secrets (distributed via secure out-of-band channel)

---

## 2. Security Guarantees

### 2.1 Message Confidentiality

| Property      | Implementation Details                                        |
| ------------- | ------------------------------------------------------------- |
| Cipher        | AES-128-CBC with unique random IV per transmission            |
| Key Isolation | Distinct keys for client-to-server and server-to-client flows |
| Key Rotation  | Cryptographic keys regenerated after each protocol round      |

**Security rationale:**

- Adversary observes only encrypted payloads
- Decryption requires keys derived from pre-shared master secret
- Compromising keys from one round does not expose other rounds

---

### 2.2 Message Integrity & Authentication

| Property           | Implementation Details                                |
| ------------------ | ----------------------------------------------------- |
| Authentication Tag | HMAC-SHA256 computed over (Header \|\| Ciphertext)    |
| Verification Order | MAC validated BEFORE attempting decryption            |
| Error Handling     | MAC validation failure triggers immediate termination |

**Security rationale:**

- Any alteration to header or ciphertext breaks MAC verification
- Adversary lacks MAC keys required for forgery
- Silent termination prevents information disclosure via error analysis

---

### 2.3 Anti-Replay Mechanisms

| Property              | Implementation Details                           |
| --------------------- | ------------------------------------------------ |
| Sequence Tracking     | Round number embedded in each message            |
| Strict Sequencing     | Messages rejected when round number mismatches   |
| Cryptographic Binding | Key evolution renders old messages undecryptable |

**Attack example:**

```
Adversary replays Round 1 CLIENT_DATA during Round 3
```

**Defense layers:**

1. **Sequence validation fails**: Server expects round 3, message contains round 1
2. **Even with modified sequence**: MAC computed using Round 1 keys fails verification with Round 3 keys

---

### 2.4 Anti-Reordering Mechanisms

Message reordering constitutes a variant of replay attacks in our design.

**Attack example:**

```
Round 1: Adversary suppresses CLIENT_DATA, allows subsequent messages
Round 2: Adversary retransmits suppressed Round 1 CLIENT_DATA
```

**Defense layers:**

1. **Sequence validation fails**: Server at Round 2 rejects Round 1 identifier
2. **Cryptographic binding fails**: Modified sequence number cannot fix MAC computed with stale keys

**Why reordering equals replay:**

- Protocol enforces strict synchronous communication (request-response pattern)
- Each round permits exactly 2 messages in predetermined order
- Any sequence violation represents replay of historical message

---

### 2.5 Anti-Reflection Mechanisms

| Property            | Implementation Details                                  |
| ------------------- | ------------------------------------------------------- |
| Direction Indicator | Message contains flow direction (0=C2S, 1=S2C)          |
| Key Separation      | Client-to-server keys differ from server-to-client keys |
| Flow Validation     | Recipient verifies expected direction indicator         |

**Attack example:**

```
Adversary reflects CLIENT_DATA back to originating client
```

**Defense layers:**

1. **Direction validation fails**: Client expects S2C (1), receives C2S (0)
2. **Cryptographic mismatch**: Message encrypted with C2S keys, client attempts S2C key verification → MAC fails

---

### 2.6 Synchronization Failure Detection

| Property              | Implementation Details                                        |
| --------------------- | ------------------------------------------------------------- |
| State Tracking        | Both endpoints maintain round counter and key state           |
| Coordinated Evolution | Keys advance only upon successful round completion            |
| Fail-Secure Behavior  | Errors trigger silent disconnection without outbound messages |

**Attack example:**

```
Adversary suppresses SERVER_AGGR_RESPONSE
- Server: advanced keys to Round N+1
- Client: remains at Round N (never received confirmation)
```

**Defense layers:**

1. Client experiences timeout, may retry or terminate
2. Client transmission using Round N keys fails server's MAC verification
3. Server silently disconnects → client detects timeout

---

### 2.7 Opcode Authorization

| Property                   | Implementation Details                                  |
| -------------------------- | ------------------------------------------------------- |
| Phase-Aware Validation     | Each opcode permitted only in designated protocol phase |
| Direction-Aware Validation | Each opcode permitted only in designated flow direction |

**Authorized Opcode Reference:**

| Opcode               | INIT C2S | INIT S2C | ACTIVE C2S | ACTIVE S2C |
| -------------------- | :------: | :------: | :--------: | :--------: |
| CLIENT_HELLO         |    ✅    |    ❌    |     ❌     |     ❌     |
| SERVER_CHALLENGE     |    ❌    |    ✅    |     ❌     |     ❌     |
| CLIENT_DATA          |    ❌    |    ❌    |     ✅     |     ❌     |
| SERVER_AGGR_RESPONSE |    ❌    |    ❌    |     ❌     |     ✅     |
| TERMINATE            |    ✅    |    ✅    |     ✅     |     ✅     |

**Attack example:**

```
Adversary retransmits CLIENT_HELLO during ACTIVE phase
```

**Defense response:**

```
InvalidOpcodeError: Opcode CLIENT_HELLO not valid in ACTIVE phase.
Valid opcodes: ['CLIENT_DATA', 'TERMINATE']
```

---

## 3. Attack Demonstrations & Countermeasures

### 3.1 MAC Corruption Attack

| Phase | Action                                 | Outcome                |
| ----- | -------------------------------------- | ---------------------- |
| 1     | Adversary intercepts message           | Message stored         |
| 2     | Adversary corrupts MAC (`[m]` → `[2]`) | Final byte modified    |
| 3     | Modified message forwarded             | Transmission completed |
| 4     | Recipient validates MAC                | **VERIFICATION FAILS** |
| 5     | Recipient terminates connection        | Silent disconnect      |

**Console output:**

```
[HMAC-VERIFY] Expected: cc8d33d14fe39661...2e
[HMAC-VERIFY] Computed: cc8d33d14fe39661...d1
[HMAC-VERIFY] Result: INVALID
[DECRYPT] HMAC VERIFICATION FAILED!
[SERVER] Client 1 TERMINATED (silent disconnect): HMAC verification failed
```

---

### 3.2 Message Replay Attack

| Phase | Action                                           | Outcome                 |
| ----- | ------------------------------------------------ | ----------------------- |
| 1     | Round 1: Adversary forwards CLIENT_DATA normally | Captured as message #1  |
| 2     | Round 2: Adversary intercepts fresh CLIENT_DATA  | Message recorded        |
| 3     | Adversary retransmits message #1 (`[r]` → `1`)   | Historical message sent |
| 4     | Server validates sequence number                 | Expected 2, received 1  |
| 5     | Server terminates connection                     | **Sequence mismatch**   |

**Alternative scenario (sequence modification):**
| Phase | Action | Outcome |
|-------|--------|---------|
| 1 | Adversary retransmits with modified sequence | Changed to round 2 |
| 2 | Server validates MAC | MAC computed with round=1 context |
| 3 | MAC validation fails | **Tampering detected** |

---

### 3.3 Packet Reordering Attack

Reordering manifests as selective message replay in this protocol:

| Phase | Action                                  | Outcome                       |
| ----- | --------------------------------------- | ----------------------------- |
| 1     | Adversary suppresses message A (`[d]`)  | A withheld                    |
| 2     | Adversary forwards message B (`[f]`)    | B transmitted                 |
| 3     | Adversary retransmits message A (`[r]`) | A transmitted late            |
| 4     | Recipient validates sequence            | A contains stale round number |
| 5     | Connection terminated                   | **Sequence mismatch**         |

**Mechanism:**

- Protocol enforces strict synchronization
- Each endpoint expects specific round identifier
- Out-of-sequence delivery = incorrect round = rejection

---

### 3.4 Synchronization Disruption Attack

| Phase | Action                                      | Outcome                        |
| ----- | ------------------------------------------- | ------------------------------ |
| 1     | Client transmits CLIENT_DATA                | Server receives                |
| 2     | Server transmits SERVER_AGGR_RESPONSE       | Adversary intercepts           |
| 3     | Adversary suppresses response (`[d]`)       | Client never receives          |
| 4     | Server advances keys to Round N+1           | Server uses updated keys       |
| 5     | Client times out, retries with Round N keys | Cryptographic mismatch         |
| 6     | Server MAC validation fails                 | **Desynchronization detected** |

**Key state divergence:**

```
Server: Round N+1, Keys_{N+1}
Client: Round N, Keys_N (awaiting response)

Client's subsequent message uses Keys_N
Server attempts verification with Keys_{N+1}
→ MAC mismatch → Silent disconnect
```

---

## 4. Protocol State Transitions

```
                    ┌─────────────────────────┐
                    │          INIT           │
                    │    (Round 0, Base       │
                    │      Key Material)      │
                    └───────────┬─────────────┘
                                │
                     CLIENT_HELLO + SERVER_CHALLENGE
                          (both validated)
                                │
                                ▼
                    ┌─────────────────────────┐
                    │         ACTIVE          │◄─────────┐
                    │   (Round N, Derived     │          │
                    │      Key Material)      │          │
                    └───────────┬─────────────┘          │
                                │                        │
              ┌─────────────────┼─────────────────┐      │
              │                 │                 │      │
        Error Detected     CLIENT_DATA +     User-Initiated │
        - MAC invalid     SERVER_RESPONSE    Termination    │
        - Round invalid    (validated)                      │
        - Opcode invalid        │                           │
        - Timeout               └───────────────────────────┘
              │                    (Key derivation,
              │                     Round increment)
              ▼
    ┌─────────────────────────────────────────────────┐
    │                   TERMINATED                     │
    │             (Silent disconnect, no              │
    │           TERMINATE message transmitted)        │
    └─────────────────────────────────────────────────┘
```

---

## 5. Key Derivation Flow

```
Base Keys (derived from Master Key K_i):
    K_i ──┬── SHA256(K_i || "C2S-ENC")[:16] ──► C2S_Enc_0
          ├── SHA256(K_i || "C2S-MAC")      ──► C2S_Mac_0
          ├── SHA256(K_i || "S2C-ENC")[:16] ──► S2C_Enc_0
          └── SHA256(K_i || "S2C-MAC")      ──► S2C_Mac_0

Post-Round R Derivation:
    C2S_Enc_{R+1} = SHA256(C2S_Enc_R || Ciphertext_R)[:16]
    C2S_Mac_{R+1} = SHA256(C2S_Mac_R || Nonce_R)
    S2C_Enc_{R+1} = SHA256(S2C_Enc_R || AggregatedData_R)[:16]
    S2C_Mac_{R+1} = SHA256(S2C_Mac_R || StatusCode_R)
```

**Security advantage:** Round-specific keys ensure:

- Round N key compromise doesn't expose Round N-1 or N+1 material
- Historical message replay fails (incorrect key material)

---

## 6. Wire Format Specification

```
┌─────────┬───────────┬─────────┬───────────┬────────┬────────────┬──────────┐
│ Opcode  │ Client ID │  Round  │ Direction │   IV   │ Ciphertext │   HMAC   │
│ (1 B)   │  (1 B)    │ (4 B)   │  (1 B)    │ (16 B) │ (variable) │  (32 B)  │
└─────────┴───────────┴─────────┴───────────┴────────┴────────────┴──────────┘
│◄──────────────────── HEADER (23 B) ────────────────►│

HMAC = HMAC-SHA256(MAC_key, Header || Ciphertext)
```

**Security properties of header inclusion:**

- Binds round number to ciphertext (prevents modification)
- Binds direction indicator to ciphertext (prevents reflection)
- Binds opcode to ciphertext (prevents substitution)
- Any header tampering breaks MAC verification

---

## 7. Implementation Rationale

### 7.1 Silent Termination Policy

**Design choice:** Server omits TERMINATE message upon error detection.

**Justification:**

1. Key desynchronization renders client unable to decrypt TERMINATE
2. Compromised channel should not be trusted for error reporting
3. Reduces protocol complexity and edge case handling
4. Client timeout mechanism handles disconnection gracefully

### 7.2 MAC-then-Decrypt Pattern

**Design choice:** MAC verification always precedes decryption.

**Justification:**

1. Eliminates padding oracle vulnerability surface
2. Enables early failure on integrity violations
3. Prevents side-channel leakage through decryption error timing

### 7.3 Out-of-Band Key Distribution

**Design choice:** Master keys provisioned external to protocol.

**Justification:**

1. Assignment specification constraint (symmetric cryptography only)
2. Models industrial/IoT deployment scenarios
3. Isolates focus to symmetric protocol security properties

---

## 8. Security Limitations

| Constraint                         | Consequence                                    | Potential Mitigation                             |
| ---------------------------------- | ---------------------------------------------- | ------------------------------------------------ |
| **DoS vulnerability**              | Adversary can suppress all transmissions       | Requires network-layer defenses                  |
| **No forward secrecy**             | Master key exposure reveals all past sessions  | Deploy periodic key rotation policy              |
| **Cross-session handshake replay** | Historical CLIENT_HELLO reusable after restart | Implement timestamp + nonce validation           |
| **No temporal validation**         | Timestamp checking not implemented             | Add timestamp verification with tolerance window |

### Cross-Session Replay Vulnerability

Currently, adversary capturing CLIENT_HELLO from Session 1 can replay it in Session 2 (post-server restart). This succeeds because:

- Round 0 is expected state
- Identical master key → identical base keys
- MAC verification succeeds

**Potential countermeasures (not implemented):**

1. Timestamp validation with acceptable clock skew window
2. Server-maintained nonce cache
3. Persistent session counter across restarts

---

## 9. Cryptographic Implementation Compliance

### Permitted Primitives (Used):

- ✅ AES-128-CBC (via `cryptography` library)
- ✅ HMAC-SHA256 (via `hmac` standard library)
- ✅ PKCS#7 padding (manual implementation)
- ✅ `os.urandom()` for cryptographic randomness

### Prohibited Primitives (NOT Used):

- ❌ ECB cipher mode
- ❌ Library-provided padding functions
- ❌ Authenticated encryption modes (AES-GCM, etc.)
- ❌ High-level encryption abstractions (Fernet, etc.)

---

## 10. Security Summary

| Attack Vector           | Detection Method                     | Protocol Response       |
| ----------------------- | ------------------------------------ | ----------------------- |
| MAC tampering           | HMAC verification                    | Silent disconnect       |
| Ciphertext modification | HMAC verification                    | Silent disconnect       |
| Intra-session replay    | Round number validation              | Silent disconnect       |
| Cross-session replay    | Currently unprotected                | See limitations section |
| Message reordering      | Round number validation              | Silent disconnect       |
| Reflection              | Direction validation + key isolation | Silent disconnect       |
| Synchronization attack  | MAC verification with evolved keys   | Silent disconnect       |
| Opcode substitution     | Phase-aware opcode validation        | Silent disconnect       |

**All MITM attacks within an active session trigger detection and silent termination.**
