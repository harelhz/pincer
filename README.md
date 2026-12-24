# 🦀 pincer

One fast Rust binary for the first hour of a pentest or CTF box.

| Command | What it does | Similar to |
|---|---|---|
| `pincer scan` | TCP port scan, service and version detection, UDP probes | nmap |
| `pincer fuzz` | Content discovery, parameter, body, header and vhost fuzzing | ffuf |
| `pincer web` | Exposed files, headers, cookies, CORS, TLS, known versions | nikto |
| `pincer dns` | Records, zone transfer, subdomain brute force | dnsenum |
| `pincer peas` | Local privilege escalation audit | linpeas / winpeas |
| `pincer recon` | `scan`, then `web` and `fuzz` on every web port found | |

> **Only use pincer on systems you own or have written permission to test.**

## Build

```bash
cargo build --release        # target/release/pincer and target/release/pincer-peas
```

## Usage

```bash
pincer scan 10.10.10.5                              # ports 1-1024 plus common high ports
pincer scan 10.0.0.0/24 -p quick                    # fast sweep of a subnet
pincer scan box.htb -p all --udp -o scan.html       # everything, with an HTML report

pincer fuzz -u http://box.htb                       # built-in wordlist, /FUZZ is implied
pincer fuzz -u http://box.htb/FUZZ -w words.txt -e php,bak -r 2
pincer fuzz -u http://box.htb -H 'Host: FUZZ.box.htb' -w subs.txt
pincer fuzz -u http://box.htb/login -X POST -d 'user=USER&pin=PIN' -w users.txt:USER -w pins.txt:PIN

pincer web https://box.htb
pincer dns example.com -r 1.1.1.1
pincer recon box.htb -o report.html
```

`-o` works with every command and picks the format from the extension: `.json` or `.html`.

### Privilege escalation audit

`pincer-peas` is the same audit as `pincer peas` in a small file of its own. For Linux
targets, link it statically so it does not depend on the target's glibc:

```bash
RUSTFLAGS="-C target-feature=+crt-static" \
  cargo build --release --bin pincer-peas --target x86_64-unknown-linux-gnu
```

For Windows, install the target and a MinGW toolchain, then:

```bash
cargo build --release --bin pincer-peas --target x86_64-pc-windows-gnu
```

Secrets are masked in the output. Pass `--show-secrets` to see them.

## How it works

- **scan** keeps many connections in flight, learns each host's round-trip time and shortens
  its timeouts to match. Ports that stay silent are retried.
- **fuzz** first asks for paths that cannot exist, then hides responses that look the same.
  Turn this off with `--no-ac`.
- **web** reports a path only when the *content* matches, not just the status code, and
  allows for servers that answer 200 to everything.
- **peas** walks the filesystem once with several threads and runs every file check on that pass.

## Speed

Median wall time against local test servers on a 16-thread machine. Both tools found the same results in every row.

| Test | pincer | Reference |
|---|---|---|
| 65,535 loopback ports | 0.18 s | nmap 1.34 s |
| 2,000 ports, simulated 40 ms latency | 0.12 s | nmap 0.99 s |
| Same, with 500 ports firewalled | 1.85 s | nmap 2.88 s |
| 119,600 word web fuzz, 64 threads | 0.47 s | ffuf 0.89 s |

nmap ran as `-sT -T4` without version detection, and pincer with `--no-service`. Real networks are
usually the bottleneck, so expect smaller differences there.

## Limits

- `scan` uses full TCP connections, not raw SYN packets. It needs no root, but it is easy to
  log. There is no OS fingerprinting and no script engine.
- Service detection and web checks cover common software. nmap and nikto have far larger databases.
- Findings based on a version number are hints, because distributions backport fixes.
- UDP ports are listed only when they answer.
- Only TLS 1.2 and 1.3 are supported, so services limited to older versions are not identified.
- The Windows audit's parsers have unit tests, but it has not yet been run on a real Windows machine.

## License

MIT
