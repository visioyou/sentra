<p align="center">
  <img src="static/logo.svg" alt="Sentra logo" width="96">
</p>

<h1 align="center">Sentra</h1>

<p align="center">
  A fast website security scanner written in Rust.<br>
  Point it at a site, get a score out of 100, and see exactly what to fix.
</p>

<p align="center">
  <img src="docs/screenshots/dashboard.png" alt="Sentra dashboard showing a scan result" width="900">
</p>

## What it checks

Sentra reads the public response of a site you enter and checks the basics that
protect visitors:

- **HTTPS** is used, and plain HTTP redirects to it
- **Security headers**: HSTS, Content-Security-Policy, X-Content-Type-Options,
  clickjacking protection (X-Frame-Options or CSP frame-ancestors),
  Referrer-Policy, and Permissions-Policy
- **TLS certificate**: protocol version, issuer, validity dates, and days
  remaining before expiry
- **Cookie flags**: Secure, HttpOnly, and SameSite on every cookie
- **Mixed content**: HTTP resources loading on an HTTPS page
- **Version disclosure**: server software versions leaked in headers

Every check explains what was found and how to fix it. The final score is
weighted, so a missing HTTPS setup costs more than a missing Referrer-Policy.

Sentra only makes normal page requests. It never exploits, brute forces, or
probes a site beyond what a browser would do. Only scan sites you own or have
permission to test.

## Quick start

You need [Rust](https://rustup.rs) installed.

```bash
git clone https://github.com/visioyou/sentra.git
cd sentra
cargo build --release
```

Scan a site from the terminal:

```bash
./target/release/sentra scan example.com
```

Or open the web dashboard:

```bash
./target/release/sentra serve
# then open http://127.0.0.1:8787
```

Running `sentra` with no arguments also starts the dashboard.

## CLI

```
sentra scan <url> [--json] [--fail-under <score>]
sentra serve [--port <port>]
sentra --help
sentra --version
```

Examples:

```bash
# Human-readable report
sentra scan https://example.com

# Machine-readable output for scripts and CI
sentra scan example.com --json

# Fail the build when the score drops below 80
sentra scan example.com --fail-under 80
```

The `--fail-under` flag makes Sentra easy to drop into CI: the command exits
with a non-zero status when a site scores below your threshold.

## Scoring

| Check                              | Points |
| ---------------------------------- | -----: |
| HTTPS                              |     15 |
| HTTP redirects to HTTPS            |     10 |
| Strict-Transport-Security (HSTS)   |     10 |
| Content-Security-Policy            |     15 |
| X-Content-Type-Options             |      5 |
| Clickjacking protection            |     10 |
| Referrer-Policy                    |      5 |
| Permissions-Policy                 |      5 |
| TLS certificate                    |     15 |
| Cookie flags                       |      5 |
| Mixed content                      |      5 |
| **Total**                          | **100** |

Warnings earn half points. Grades run from A+ (95 and up) to F (below 60).

## How it works

Sentra is a single Rust binary. The CLI and the dashboard share the same
scanning engine:

- A small built-in HTTP/1.1 client fetches the page and follows redirects
  manually, so the final URL and headers are the ones that get graded. It
  honours the standard `HTTPS_PROXY` environment variables
- `rustls` performs a real TLS handshake to read the certificate the server
  presents, verified against the Mozilla root store
- `tiny_http` serves the dashboard on localhost; the page itself is embedded
  in the binary, so there is nothing else to deploy

## License

MIT. See [LICENSE](LICENSE).
