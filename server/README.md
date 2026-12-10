# `epoxy-server`
Performant server implementation of the Wisp protocol in Rust, made for epoxy-client.

You can view a recent flamegraph of the server under load [here](flamegraph.svg?raw=true).

## Building

```bash
cargo b -r
```
The executable will be placed at `target/release/epoxy-server`.
You can optionally add the environment variable `RUSTFLAGS="-C target-cpu=native"` to optimize for the current CPU.

## Configuration
`epoxy-server` is configured through a configuration file in either TOML, JSON, or YAML. Pass the configuration file's path as an argument to `epoxy-server`.

The defaults can be printed with the command line option `--default-config` and the configuration file format can be changed from the default of TOML with the command line option `--format`. Documentation for the available configuration options is in [`src/config.rs`](src/config.rs).

## Signals
- `SIGUSR1` logs the server's stats.
- `SIGUSR2` shuts down gracefully: the server stops accepting connections, disconnects every client (wisp connections are closed with reason `0x02`, wsproxy websockets with code 1001), waits up to `server.graceful_shutdown_timeout` seconds for them to finish closing, pushes the last usage if `[server.stats_push]` is set, and exits.
- `SIGTERM` and `SIGINT` exit right away. With `[server.stats_push]` set, the last usage is pushed first.

## Usage push and quotas
With `[server.stats_push]` set, the server pushes how many bytes each user moved to an outside service, which can have users disconnected. A user is `user:<name>` for password-extension users, `ip:<addr>` (IPv6 masked to `server.ipv6_user_prefix` bits, as `ip:<addr>/<prefix>`) for everyone else, or `client:<uuid>` when nothing better is known (such as loopback clients behind a proxy without real IP headers).

Both endpoints get `Content-Type: application/json` and, if `token` is set, `Authorization: Bearer <token>`, or the bare token in the `token_header` header if that is set.

### `url`: usage push
Every `interval` seconds, a `POST` with an `Idempotency-Key` header equal to `batch_id`:
```json
{
  "version": 1,
  "batch_id": "6f1c…",
  "server": "<server_name>",
  "instance": "<random per process>",
  "seq": 0,
  "period_start_ms": 1764800000000,
  "period_end_ms": 1764800060000,
  "users": [
    { "user": "user:alice", "type": "password", "name": "alice", "up": 1024, "down": 4096 },
    { "user": "ip:203.0.113.7", "type": "ip", "addr": "203.0.113.7", "prefix": 32, "up": 0, "down": 10 },
    { "user": "client:<uuid>", "type": "client", "id": "<uuid>", "up": 5, "down": 5 }
  ]
}
```
`up` is client → upstream bytes and `down` is upstream → client bytes, both during the batch's period. Batches go one at a time, and one that has to be retried is sent again byte for byte, so the receiver should apply each `batch_id` once.

- `2xx` or `409`: taken. The body may be empty, or:
  ```json
  { "disconnect": [{ "user": "user:alice", "reason": "quota exceeded", "cache_secs": 300 }] }
  ```
  Every client of each listed user is disconnected, and the user is turned away without asking for `cache_secs` (default `blocked_cache`). `reason` is optional.
- `400`, `413` or `422`: the batch is dropped.
- Anything else, or no answer within `timeout`: the same batch is sent again next interval.

### `check_url`: quota check
Optional. Before a new client of a user with no cached answer may open streams, a `POST` of:
```json
{ "version": 1, "server": "<server_name>", "user": "user:alice", "type": "password", "name": "alice" }
```
to which the receiver answers `{ "blocked": false }` or `{ "blocked": true, "reason": "quota exceeded" }`, with an optional `cache_secs` overriding `allowed_cache`/`blocked_cache`. Clients of the same user wait on one check. A check that fails or takes longer than `check_timeout` is decided by `on_check_error`. `client:` users are never checked.
