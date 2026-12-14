# Proton Mail Bridge for your LAN

A fork of [Proton Mail Bridge](https://github.com/ProtonMail/proton-bridge)
trimmed down to one job: run bridge headless in a Docker container, let any
IMAP/SMTP mail client on your LAN connect to it, and configure everything from
a web page served by the container.

<img src="docker/screenshot.png" alt="The web UI: an account card with the IMAP and SMTP settings for mail clients, and the Proton sign-in form" width="720">

## Quick start

```sh
docker run -d --name mailbridge --restart unless-stopped \
  -p 8080:8080 -p 143:143 -p 587:587 \
  -v mailbridge-data:/data \
  ghcr.io/avandeputte/proton-bridge:latest
```

Then open `https://<your-server>:8080`, choose a password for the page, and
add your Proton account. The page then shows the server, port, username and
password to enter in your mail client.

**Full instructions, configuration and security notes: [docker/README.md](docker/README.md).**

Optionally, `-e MAILBRIDGE_DOVECOT=on` puts a Dovecot server between your mail
clients and bridge, kept in two-way sync, for fast full-text search and a
complete IMAP server. See
[Dovecot mode](docker/README.md#dovecot-mode-full-text-search-and-a-standard-imap-server-optional).

With a domain name of your own, the container can also fetch and renew a
Let's Encrypt certificate for the web page, IMAP and SMTP, so that browsers
and mail clients stop asking about self-signed certificates. It is set up in
the web UI. See
[A certificate that mail clients and browsers trust](docker/README.md#a-certificate-that-mail-clients-and-browsers-trust-optional).

The web UI also sets other port numbers, the addresses to show when the
container sits behind a reverse proxy
([Ports and addresses](docker/README.md#ports-and-addresses)), and hands out
profiles that set the account up in Mail on iPhone, iPad and Mac
([set-up with a profile](docker/README.md#iphone-ipad-and-mac-set-up-with-a-profile)).

The container can also be an [MCP](https://modelcontextprotocol.io) server:
switched on in the web UI, it lets an AI assistant such as Claude Code search,
read, file, draft and send mail, behind an access token of its own and
switches for what the assistant may do. See
[MCP server](docker/README.md#mcp-server-an-ai-assistant-for-your-mail-optional).

## What is in this repository

| Path | Contents |
|---|---|
| `docker/` | Dockerfile, compose example, and `mailbridge`: the supervisor, web UI, LAN port forwarder, the optional Dovecot sync and the optional Let's Encrypt certificate. |
| `.github/workflows/` | Builds the image for amd64 and arm64 and publishes it to `ghcr.io/avandeputte/proton-bridge`. |
| `cmd/Desktop-Bridge`, `internal/`, `pkg/` | Proton Mail Bridge itself, unmodified, minus the parts a headless Linux container never uses. |
| `Makefile` | `make build` builds the headless bridge binary, `make docker` builds the image. |

Removed compared to upstream: the Qt desktop GUI, the launcher, installers and
icons, Windows- and macOS-only code, Proton's CI configuration, the
integration test suite and developer utilities. The bridge code that remains
is unmodified upstream source, which keeps merging new upstream releases
straightforward: take upstream's version of every file that still exists here
and keep the deletions.

Based on Proton Mail Bridge 3.27.2. See [Changelog.md](Changelog.md) for
upstream's release history.

## License

GPLv3, see [LICENSE](LICENSE). Proton Mail Bridge is copyright Proton AG;
see [COPYING_NOTES.md](COPYING_NOTES.md) for third-party notices.
