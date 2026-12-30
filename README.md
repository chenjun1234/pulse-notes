# pulse-notes

Portable relay for the eight borrowed exits. One process routes:

- /us
- /ca
- /kr
- /jp
- /cz
- /by
- /ge
- /tr

/ is treated as /us, matching the current US entry path.

Secrets and landing addresses are read only from environment variables:

- UUID
- PROXYIP_US (falls back to PROXYIP)
- EXIT_MAP, JSON object of route -> "host:port" or {"host","port"}
- PROXYIP_CA and the other PROXYIP_<KEY> names, if EXIT_MAP has no entry

Behavior kept from the verified local fix:

- frames that arrive before the outbound connection is ready are queued and replayed in order
- a VLESS header split across frames is reassembled before parsing
- early data in Sec-WebSocket-Protocol is accepted
- direct TCP is tried first; the configured landing is used only if direct connect fails

Local check:

    node test.mjs

The local test uses a loopback target and does not need real landing addresses.

Deploy target prepared for: Render Free web service, Docker, service name pulse-notes.
Do not put this source in a public repository together with real environment values.
