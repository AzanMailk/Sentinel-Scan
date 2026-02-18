SentinelScan

A lightweight defensive network scanner built in Python for educational and lab environments.

SentinelScan performs host discovery, port scanning, service detection, SSL inspection, and basic OS fingerprinting. It generates structured JSON reports for analysis and documentation.

Overview

SentinelScan is designed as a learning-focused network reconnaissance tool. It demonstrates:

Async network scanning

TCP socket communication

SSL certificate parsing

DNS resolution

OS fingerprint heuristics

Cross-platform system interaction

Structured reporting

This project is intended for educational and authorized environments only.

Features

DNS resolution (forward + reverse lookup)

Host availability check with latency measurement

Async TCP port scanning (default 1–1024)

Open port detection

Banner grabbing

Basic OS guess via TTL heuristic

SSL certificate inspection (issuer + expiration)

Traceroute path mapping

JSON report generation

How It Works

Resolves domain to IP address

Checks if host is reachable

Estimates OS using TTL response

Performs asynchronous TCP port scan

Extracts service banners

Inspects SSL certificate (if HTTPS detected)

Executes traceroute

Saves structured scan results as JSON
