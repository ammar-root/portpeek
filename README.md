# portpeek

A small TCP port scanner for checking machines you own. It opens a normal TCP connection to each port and reports the ones that accept it.

Standard library only. No dependencies, no packet crafting, no fingerprinting.

## Why another port scanner

Because the usual ones are 3000 lines and print more than I need. `portpeek` answers one question: which of these ports are open on this host? It scans in parallel, keeps output readable, and has a `--json` mode for scripts.

Use it on your own servers, your own containers, or a host you have permission to test.

## Install

```bash
git clone https://github.com/ammar-root/portpeek.git
cd portpeek
install -Dm755 portpeek.py ~/.local/bin/portpeek
```

## Usage

```bash
# the default short list of common ports on localhost
portpeek

# a specific host and ports
portpeek 192.168.1.10 -p 22,80,443

# ranges, with a longer timeout for a slow network
portpeek 10.0.0.5 -p 1-1024 -t 1.0

# read the first line each service sends
portpeek 127.0.0.1 -p 22,80 --banner

# JSON for scripts
portpeek 127.0.0.1 -p 22,80 --json
```

| Flag | Meaning |
| --- | --- |
| `-p, --ports` | ports: `22`, `22,80,443`, `8000-8010`, or any mix |
| `-t, --timeout` | connect timeout in seconds (default `0.5`) |
| `-w, --workers` | parallel connections (default `100`) |
| `--banner` | read up to 80 bytes the service sends on connect |
| `--json` | print `{host, address, scanned, open: [...]}` |

Example:

```
$ portpeek 192.168.1.10 -p 22,80,3306
scanned 3 ports on 192.168.1.10 (192.168.1.10)
  open  22    ssh
  open  80    http
```

## How it works

- `parse_ports` turns the port specification into a sorted, de-duplicated list and rejects anything out of range.
- `scan_port` is one `socket.create_connection` with a timeout; a refused or timed-out connection counts as closed.
- `scan` runs the checks on a thread pool and returns the open ports in order.
- `--banner` connects a second time and reads whatever the service volunteers.

## Tests

```bash
python3 -m unittest -v
```

20 tests, including a real listening socket on localhost to prove open ports are found, closed ports are not, and banners are read.

## Requirements

Python 3.9 or newer.

## License

MIT. See [LICENSE](LICENSE).
