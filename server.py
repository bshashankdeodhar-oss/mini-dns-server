import socket
import struct
import time

# -----------------------------
# Configuration
# -----------------------------
HOST = "0.0.0.0"
PORT = 53                 # Change to 5353 if port 53 is blocked
UPSTREAM_DNS = ("8.8.8.8", 53)  # Upstream resolver

# Static records
STATIC_RECORDS = {
    "mydomain.local": {"type": "A", "value": "192.168.1.100"},
    "ipv6.local": {"type": "AAAA", "value": "2001:0db8::1"},
    "mail.local": {"type": "MX", "value": "mail.local"}
}

# Cache: key=domain, value=(response_bytes, expiry_time)
CACHE = {}

# Logging
LOG_FILE = "queries.log"

# Performance counters
total_queries = 0
cache_hits = 0
static_hits = 0
forwarded_queries = 0

# -----------------------------
# Helper Functions
# -----------------------------
def log_query(domain, client_ip, source):
    timestamp = time.strftime('%Y-%m-%d %H:%M:%S')
    with open(LOG_FILE, "a") as f:
        f.write(f"{timestamp} - {client_ip} - {domain} - {source}\n")

def forward_to_upstream(data):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2)
        s.sendto(data, UPSTREAM_DNS)
        response, _ = s.recvfrom(512)
        s.close()
        return response
    except socket.timeout:
        print("Upstream DNS did not respond.")
        return None

def build_static_response(data, record_type, value):
    """Build DNS response for static records"""
    transaction_id = data[:2]
    flags = b'\x81\x80'  # standard query response
    qdcount = data[4:6]
    ancount = struct.pack('!H', 1)
    nscount = b'\x00\x00'
    arcount = b'\x00\x00'

    header = transaction_id + flags + qdcount + ancount + nscount + arcount
    question = data[12:]  # copy question

    # Answer section
    name = b'\xc0\x0c'  # pointer to start of question
    if record_type == "A":
        type_ = b'\x00\x01'
        rdata = bytes(map(int, value.split('.')))
    elif record_type == "AAAA":
        type_ = b'\x00\x1c'
        rdata = bytes(int(x, 16) for x in value.replace(":", "").zfill(32).decode('hex'))
        # For simplicity, could be a placeholder if not used
        rdata = b'\x00'*16
    elif record_type == "MX":
        type_ = b'\x00\x0f'
        # preference 10 + domain in DNS format
        rdata = b'\x00\x0a' + b''.join([bytes([len(part)]) + part.encode() for part in value.split(".")]) + b'\x00'
    else:
        return None

    class_ = b'\x00\x01'
    ttl = struct.pack('!I', 300)
    rdlength = struct.pack('!H', len(rdata))
    answer = name + type_ + class_ + ttl + rdlength + rdata
    return header + question + answer

def extract_domain(data):
    """Parse DNS query and extract domain name"""
    domain_parts = []
    offset = 12
    while True:
        length = data[offset]
        if length == 0:
            offset += 1
            break
        domain_parts.append(data[offset+1:offset+1+length].decode())
        offset += length + 1
    return '.'.join(domain_parts)

# -----------------------------
# Main Server Loop
# -----------------------------
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind((HOST, PORT))
print(f"DNS server running on {HOST}:{PORT}")

while True:
    data, addr = sock.recvfrom(512)
    client_ip = addr[0]
    domain = extract_domain(data)
    total_queries += 1
    response = None
    source = ""

    # Check static records
    if domain in STATIC_RECORDS:
        record = STATIC_RECORDS[domain]
        response = build_static_response(data, record["type"], record["value"])
        source = "static"
        static_hits += 1
        print(f"Static record: {domain} -> {record['value']}")

    # Check cache
    elif domain in CACHE:
        resp, expiry = CACHE[domain]
        if time.time() < expiry:
            response = resp
            source = "cache"
            cache_hits += 1
            print(f"Cache hit for {domain}")
        else:
            del CACHE[domain]  # expired

    # Forward to upstream
    if response is None:
        response = forward_to_upstream(data)
        if response:
            source = "upstream"
            forwarded_queries += 1
            CACHE[domain] = (response, time.time() + 60)
            print(f"Forwarded to upstream: {domain}")

    # Send response
    if response:
        sock.sendto(response, addr)
        log_query(domain, client_ip, source)
    else:
        print(f"No response for {domain}")

    # Optional: print performance
    print(f"Total: {total_queries}, Static: {static_hits}, Cache: {cache_hits}, Upstream: {forwarded_queries}")
