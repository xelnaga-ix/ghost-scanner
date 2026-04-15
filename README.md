# GhostScan

TCP port scanner with banner grabbing and ASCII topology mapping.

## Install

```bash
pip install git+https://github.com/xelnaga-ix/ghost-scanner.git
```

## Usage

```bash
# Basic scan (ports 1–1024)
ghostscan 192.168.1.1

# Specific ports
ghostscan scanme.nmap.org -p 22,80,443,8080,3306

# Top 100 known ports, 200 threads
ghostscan 10.0.0.1 -p top100 -t 200

# Fast scan without banner grabbing
ghostscan 192.168.1.1 --no-banner --threads 300
```
