# NetLeak-auditor

A defensive Python packet-auditing CLI tool built with **Scapy** and paired with **Wireshark** for visual verification. It inspects saved `.pcapng` captures to spot risky network patterns and unencrypted traffic.

## Detection Rules (`rules.py`)

* **HTTP Port 80 Inspection (`find_http_port_80`):** Finds TCP packets using port `80` as source or destination (Wireshark filter: `tcp.port == 80`).
* **ARP Spoofing Detection (`detect_arp_spoofing`):** Tracks unique sender MAC addresses seen per sender IP address and flags conflicts where one IP maps to multiple MACs (Wireshark filter: `arp`).
* **TCP SYN Port Scan Detection (`detect_port_scans`):** Groups `SYN`-only TCP packets by `(source_ip, destination_ip)` and alerts when unique destination ports reach a configurable threshold (Wireshark filter: `tcp.flags.syn == 1 and tcp.flags.ack == 0`).
* **Cleartext Protocol & Payload Detection (`detect_cleartext_protocols`):** Flags traffic on legacy cleartext ports (`21` FTP, `23` Telnet, `80` HTTP) and scans raw payloads for plaintext auth/credential markers such as `USER `, `PASS `, `Authorization:`, and `password=`.

## Project Structure

```text
netleak-auditor/
├── auditor.py          # CLI entry point that loads a .pcapng file and runs rules
├── rules.py            # Packet inspection and alert detection functions
├── requirements.txt    # Python dependencies
├── .gitignore          # Ignored virtual environment, cache, and editor files
└── samples/            # Sample .pcapng captures for testing (keep sensitive data out)
