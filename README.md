# Mini-DNS Server

A lightweight UDP DNS resolver and forwarding server implemented from scratch in Python using the standard library (`socket`, `struct`, `time`).

## Features

- **Static DNS Records:** Resolves configured local records (`A`, `AAAA`, and `MX`) directly by constructing raw DNS response packets (`build_static_response`) with a 300-second TTL.
- **In-Memory TTL Caching:** Caches upstream DNS responses for 60 seconds and evicts expired entries on lookup.
- **Upstream Forwarding:** Forwards uncached, non-static queries over UDP to `8.8.8.8:53` with a 2-second timeout.
- **Query Logging & Metrics:** Appends timestamped client IP, domain, and resolution source (`static`, `cache`, `upstream`) entries to `queries.log` and prints live counters (`Total`, `Static`, `Cache`, `Upstream`).

## Usage

Run the server (requires elevated privileges to bind UDP port `53`, or change `PORT = 53` to `5353` in `server.py`):

```bash
python server.py
```

Test resolution against the running server (for example on port `53`):

```bash
nslookup mydomain.local 127.0.0.1
nslookup google.com 127.0.0.1
```
