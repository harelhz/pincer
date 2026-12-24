# 🦀 pincer

One fast Rust binary for the first hour of a pentest or CTF box. Point `recon` at a target and it
finds the ports, asks every service what it gives away, audits TLS, checks, crawls and fuzzes the
web sites, and ends with what to fix first and what to try next.

![An HTML report of pincer recon](docs/report.jpg)

| Command | What it does | Similar to |
|---|---|---|
| `pincer recon` | All of the below in one go, for one host or a whole network | |
| `pincer scan` | TCP and UDP ports, versions, OS hints; `--deep` lists shares, users, exports and more | nmap |
| `pincer tls` | Protocols, cipher suites, certificate, known weak spots, a grade from A+ to F | testssl.sh |
| `pincer web` | Exposed files, headers, cookies, CORS, methods, outdated software | nikto |
| `pincer crawl` | Links, forms, API calls and secrets in HTML and JavaScript | katana |
| `pincer fuzz` | Paths, parameters, headers, bodies and virtual hosts | ffuf |
| `pincer dns` | Records, zone transfer, subdomains, reverse lookups | dnsenum |
| `pincer peas` | Local privilege escalation audit | linpeas, winpeas |
| `pincer diff` | What changed between two scans | ndiff |

> **Only use pincer on systems you own or have written permission to test.**

## Build

```bash
cargo build --release        # target/release/pincer and target/release/pincer-peas
```

Needs Rust 1.88 or newer. `pincer completions bash` (or zsh, fish, powershell) prints shell completions.

## Usage

```bash
pincer recon 10.10.10.5 -o report.html              # the whole tour
pincer recon 10.0.0.0/24 --skip crawl,fuzz          # a network, without the slow web stages

pincer scan 10.10.10.5                              # ports 1-1024 plus common high ports
pincer scan 10.0.0.0/24 --top 100                   # quick sweep of a subnet
pincer scan box.htb -p all --udp --deep             # everything, with details from each service
sudo pincer scan 10.0.0.0/24 -p all --syn           # raw packets, much quicker on slow links

pincer tls example.com mail.example.com:25          # STARTTLS is chosen by port
pincer web https://box.htb --checks mine.toml       # with your own checks, see examples/checks.toml
pincer crawl https://box.htb -H 'Cookie: session=...'

pincer fuzz -u http://box.htb                       # built-in word list, /FUZZ is implied
pincer fuzz -u http://box.htb/FUZZ -w words.txt -e php,bak -r 2
pincer fuzz -u http://box.htb -H 'Host: FUZZ.box.htb' -w subs.txt
pincer fuzz --request login.txt -w users.txt:USER -w pins.txt:PIN --mode pitchfork

pincer dns example.com -r 1.1.1.1 --permute
pincer peas --watch 90                              # also catches cron jobs that nobody lists
```

`Ctrl-C` stops a run and keeps what was found so far. Press it twice to quit at once.

### Reports

`-o` works with every scan, can be repeated, and picks the format from the extension:

| Extension | For |
|---|---|
| `.html` | People: one file with search, filters and advice, no network access needed |
| `.md` | Notes and tickets |
| `.json` | Scripts, `pincer diff` and `pincer report` |
| `.xml` | Tools that read nmap XML |

```bash
pincer scan 10.0.0.0/24 -o monday.json
pincer diff monday.json friday.json --exit-code     # exit code 2 if something changed
pincer report friday.json -o friday.html            # convert later
```

### Privilege escalation audit

`pincer-peas` is the same audit as `pincer peas` in a small file of its own. For Linux targets,
link it statically so it does not depend on the target's glibc:

```bash
RUSTFLAGS="-C target-feature=+crt-static" \
  cargo build --release --bin pincer-peas --target x86_64-unknown-linux-gnu
```

For Windows, install the target and a MinGW toolchain, then:

```bash
cargo build --release --bin pincer-peas --target x86_64-pc-windows-gnu
```

It only reads. It follows cron jobs, services, sudo rules and running programs to every script,
library and directory they use, and reports the ones you can change. Secrets are masked in the
output unless you pass `--show-secrets`. `--fast` leaves out the search for them.

## How it works

- **scan** keeps many connections in flight, learns each host's round-trip time and shortens its
  timeouts to match. It notices lost packets, slows down and asks again.
- **scan --deep** knows how to question more than 30 kinds of service, among them SMB, LDAP, RDP,
  NFS, SNMP, Redis, MongoDB, Docker and Kubernetes. It tries access without a password and the SNMP
  community `public`, but guesses no passwords.
- **tls** writes its own handshakes, so it can test versions and suites that no library offers any more.
- **web** reports a path only when the *content* matches and a made-up path next to it looks different.
- **crawl** sends only GET requests and leaves links alone that look like logout, delete or reset.
- **fuzz** first asks for paths that cannot exist, then hides answers that look the same. Turn this
  off with `--no-ac`. It slows down when the server asks for that.
- **peas** walks the file system once with several threads and runs every file check on that pass.

## Limits

- A finding named "Check ... for CVE-..." comes from the version a service reports. Distributions
  often fix a bug without changing that version, so confirm it before you report it.
- Most checks for databases, mail servers, message queues and Active Directory were tested against
  imitations of those services, not against the real products.
- The Windows audit was developed on Linux and has **never been run on a real Windows system**.
- `--syn` works on Linux only and needs root or `CAP_NET_RAW`. So far it was only tested in virtual
  networks on one machine.
- `tls` does not test SSLv2.
- `peas --watch` can miss jobs that end within a millisecond.
- `crawl` does not run JavaScript. It reads scripts for addresses instead.
- Brotli and zstd answers are not decoded.
- There is no script engine like nmap's NSE. `web` accepts your own checks from a TOML file.

## Credits

- `peas` links to [GTFOBins](https://gtfobins.github.io) for the techniques it names.
- The most common names in the built-in subdomain list follow [SecLists](https://github.com/danielmiessler/SecLists) (MIT).

## License

MIT
