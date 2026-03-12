# TLS 1.3 Key Harvester (Algorithm Substitution Attack)

This repository contains a Proof of Concept (PoC) for a supply chain "Algorithm Substitution Attack" targeting the TLS 1.3 handshake. By subtly modifying a TLS library, we exfiltrate the Client's Ephemeral Private Key through the standard, unencrypted ClientHello message. The harvester script then parses a network capture (PCAP) to reconstruct the full key schedule and decrypt the session.
## Repository Structure

    * harvester.py: The Python-based extraction engine. It parses PCAPs, performs ECDHE shared secret calculation, runs the TLS 1.3 HKDF key schedule, and generates a Wireshark-compatible key log.

    * ssl_client.c: Modified Mbed TLS client source to trigger the exfiltration.

    * ssl_tls13_generic.c: Modified library core to facilitate the key-to-random field mapping.

## How It Works: The Attack Logic

The attack relies on the fact that the 32-byte Random field in the ClientHello is intended to be purely random. In our modified version, we replace this "random" data with the actual x25519 Private Key generated for that specific session.
1. Library Modification (ssl_client.c & ssl_tls13_generic.c)

We made two critical changes to the Mbed TLS (or similar) library:

    * Private Key Access: We intercepted the internal handshake state just after the x25519 key pair is generated but before the ClientHello is sent.

    * The Overwrite: Instead of filling the client_hello.random buffer with entropy from the hardware RNG, we used memcpy to copy the 32 bytes of the Private Key directly into that buffer.

    * Result: The private key is broadcasted in plaintext to any observer on the network as the Client Random value.

2. The Harvester Script (harvester.py)

The script acts as the "Eavesdropper." It performs the following steps:

    * Packet Reassembly: Reconstructs the Client Random from Scapy (fixing the gmt_unix_time legacy split).

    * ECDHE Calculation: Uses the leaked private key and the server's public key (from the KeyShare extension) to compute the Shared Secret.

    * Key Schedule: Implements the RFC 8446 HKDF-Extract/Expand-Label logic to derive the Handshake Secret and Traffic Secrets.

    * Wireshark Integration: Automatically generates a wireshark_keys.log file in the NSS Key Log format.

## Usage
1. Capture Traffic

Run your modified TLS client and capture the handshake:

```tcpdump -i any port 443 -w handshake.pcapng```

2. Run the Harvester

```python3 harvester.py handshake.pcapng```

3. Decrypt in Wireshark

    * Open handshake.pcapng in Wireshark.

    * Go to Edit > Preferences > Protocols > TLS.

    * Set (Pre)-Master-Secret log filename to the generated wireshark_keys.log.

    * Watch the encrypted packets transform into plaintext.

Result:
* Private key leaked: 
<img width="1909" height="863" alt="image" src="https://github.com/user-attachments/assets/47898a0b-5ab2-42f4-ba7e-317ad2945fdd" />

* Wireshark able to see the normally encrypted extensions, certificate etc.:
<img width="940" height="857" alt="image" src="https://github.com/user-attachments/assets/f433fbf0-e8f4-409e-bdd9-a5e9644679aa" />

<img width="699" height="560" alt="image" src="https://github.com/user-attachments/assets/a3aa6512-93cb-4252-aadf-9dee27a575e9" />

