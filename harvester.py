import struct
import sys
from scapy.all import *
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.primitives import hashes, hmac

# Load Scapy's native TLS layer
load_layer("tls")

# =======================================================================
# 1. TLS 1.3 HKDF CRYPTOGRAPHIC PRIMITIVES (RFC 8446)
# =======================================================================

def hkdf_extract(salt, ikm, hash_alg=hashes.SHA256()):
    """HKDF-Extract: PRK = HMAC-Hash(salt, IKM)"""
    if salt is None or len(salt) == 0:
        salt = b"\x00" * hash_alg.digest_size
    h = hmac.HMAC(salt, hash_alg)
    h.update(ikm)
    return h.finalize()

def hkdf_expand_label(secret, label, context, length, hash_alg=hashes.SHA256()):
    """TLS 1.3 specific HKDF-Expand-Label function."""
    tls13_label = b"tls13 " + label
    
    # Structure: Length (uint16) | Label Length (uint8) | Label | Context Length (uint8) | Context
    hkdf_label = (
        struct.pack(">H", length) +
        struct.pack(">B", len(tls13_label)) + tls13_label +
        struct.pack(">B", len(context)) + context
    )
    
    hkdf = HKDFExpand(algorithm=hash_alg, length=length, info=hkdf_label)
    return hkdf.derive(secret)

def derive_secret(secret, label, messages_hash, hash_alg=hashes.SHA256()):
    """Wrapper to expand a secret using the Handshake Transcript Hash."""
    return hkdf_expand_label(secret, label, messages_hash, hash_alg.digest_size, hash_alg)

# =======================================================================
# 2. CORE DECRYPTION ENGINE
# =======================================================================

def run_tls13_key_schedule(client_random_hex, server_pubkey_hex, transcript_hash_bytes):
    print("\n[*] --- INITIATING CRYPTOGRAPHIC DERIVATION --- [*]")
    
    # A. Reconstruct Keys and Compute Shared Secret
    try:
        client_priv_bytes = bytes.fromhex(client_random_hex)
        client_private_key = x25519.X25519PrivateKey.from_private_bytes(client_priv_bytes)
        
        server_pub_bytes = bytes.fromhex(server_pubkey_hex)
        server_public_key = x25519.X25519PublicKey.from_public_bytes(server_pub_bytes)
        
        shared_secret = client_private_key.exchange(server_public_key)
        print(f"[+] ECDHE Shared Secret    : {shared_secret.hex()}")
    except Exception as e:
        print(f"[-] Key derivation failed: {e}")
        return

    # B. The Key Schedule (Assuming SHA-256 / AES-256-GCM / ChaCha20)
    hash_len = 32
    key_len = 32 
    iv_len = 12  

    # Phase 1: Early Secret (No PSK)
    empty_hash = hashes.Hash(hashes.SHA256())
    empty_hash.update(b"")
    empty_hash_digest = empty_hash.finalize()
    
    early_secret = hkdf_extract(b"\x00" * hash_len, b"\x00" * hash_len)
    
    # Phase 2: Handshake Secret
    derived_secret = derive_secret(early_secret, b"derived", empty_hash_digest)
    handshake_secret = hkdf_extract(derived_secret, shared_secret)
    print(f"[+] Handshake Secret       : {handshake_secret.hex()}")

    # Phase 3: Traffic Secrets (Using the exact Handshake Transcript Hash)
    c_hs_traffic_secret = derive_secret(handshake_secret, b"c hs traffic", transcript_hash_bytes)
    s_hs_traffic_secret = derive_secret(handshake_secret, b"s hs traffic", transcript_hash_bytes)

    # Phase 4: Final Keys and IVs
    client_key = hkdf_expand_label(c_hs_traffic_secret, b"key", b"", key_len)
    client_iv = hkdf_expand_label(c_hs_traffic_secret, b"iv", b"", iv_len)
    server_key = hkdf_expand_label(s_hs_traffic_secret, b"key", b"", key_len)
    server_iv = hkdf_expand_label(s_hs_traffic_secret, b"iv", b"", iv_len)

    print("\n[*] --- FINAL HANDSHAKE ENCRYPTION KEYS --- [*]")
    print(f"[+] Client Write Key : {client_key.hex()}")
    print(f"[+] Client Write IV  : {client_iv.hex()}")
    print(f"[+] Server Write Key : {server_key.hex()}")
    print(f"[+] Server Write IV  : {server_iv.hex()}")
    print("[*] ----------------------------------------- [*]\n")


    # =======================================================================
    # 5. GENERATE WIRESHARK SSLKEYLOGFILE
    # =======================================================================
    keylog_path = "wireshark_keys.log"
    with open(keylog_path, "w") as f:
        # Format: <LABEL> <ClientRandom> <Secret>
        f.write(f"CLIENT_HANDSHAKE_TRAFFIC_SECRET {client_random_hex} {c_hs_traffic_secret.hex()}\n")
        f.write(f"SERVER_HANDSHAKE_TRAFFIC_SECRET {client_random_hex} {s_hs_traffic_secret.hex()}\n")
    
    print(f"[+] Wireshark key log successfully written to: {keylog_path}")
    print("[*] ----------------------------------------- [*]\n")


# =======================================================================
# 3. PACKET PARSING & TRANSCRIPT HASHING
# =======================================================================

def eavesdrop(pcap_path):
    print(f"[*] Reading PCAP: {pcap_path}")
    try:
        packets = rdpcap(pcap_path)
    except FileNotFoundError:
        print(f"[-] Error: Could not find {pcap_path}.")
        sys.exit(1)
        
    client_random = None
    server_pubkey = None
    
    # Buffers to hold the exact raw bytes of the handshake messages
    ch_raw_bytes = b""
    sh_raw_bytes = b""

    for pkt in packets:
        # 1. Parse Client Hello
        if TLSClientHello in pkt:
            ch = pkt[TLSClientHello]
            
            # --- FIX: REASSEMBLE THE SPLIT 32-BYTE RANDOM FIELD ---
            # Scapy parses the first 4 bytes as a UNIX timestamp integer. 
            # We pack it back into 4 raw bytes (>I) and append the remaining 28 bytes.
            time_bytes = struct.pack(">I", ch.gmt_unix_time)
            full_random_bytes = time_bytes + ch.random_bytes
            
            client_random = full_random_bytes.hex()
            
            # Call raw() directly on the 'ch' object for the Transcript Hash
            ch_raw_bytes = raw(ch)
            
            print(f"[+] Found ClientHello. Reassembled Leaked Key: {client_random}")

        # 2. Parse Server Hello
        elif TLSServerHello in pkt:
            sh = pkt[TLSServerHello]
            
            # FIX: Call raw() directly on the 'sh' object
            sh_raw_bytes = raw(sh)
            
            if TLS_Ext_KeyShare_SH in sh:
                server_pubkey = sh[TLS_Ext_KeyShare_SH].server_share.key_exchange.hex()
                print(f"[+] Found ServerHello. Server PubKey: {server_pubkey}")
            
            # We have everything we need after the Server Hello!
            break

    if not (client_random and server_pubkey and ch_raw_bytes and sh_raw_bytes):
        print("[-] Could not find a complete TLS 1.3 Handshake in the PCAP.")
        return

    # Create the Transcript Hash (SHA-256 of ClientHello + ServerHello bytes)
    transcript_hasher = hashes.Hash(hashes.SHA256())
    transcript_hasher.update(ch_raw_bytes + sh_raw_bytes)
    transcript_hash_digest = transcript_hasher.finalize()
    
    print(f"[+] Transcript Hash        : {transcript_hash_digest.hex()}")

    # Run the math
    run_tls13_key_schedule(client_random, server_pubkey, transcript_hash_digest)



if __name__ == "__main__":
    # Ensure you pass the PCAP file as an argument, or default to handshake.pcapng
    pcap_file = sys.argv[1] if len(sys.argv) > 1 else "handshake.pcapng"
    eavesdrop(pcap_file)
