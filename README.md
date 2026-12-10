# telltaledns-qlog-scrub

Removes every query-log row for a domain (and its subdomains) from [TelltaleDNS](https://github.com/paimonsoror/telltaledns) query-log segments, rewriting each affected file in place.

TelltaleDNS stores its query log as append-only columnar segments (`qlog/YYYY/MM/DD/HH-<node>-<part>.seg`, and `qlog-nodes/<node-id>/...` for logs shipped by other nodes) and has no command to delete individual rows. `[exclusions]` only keeps names out of the log from the next query on. This tool covers the rows already written.

## How it works

- Reads each segment with TelltaleDNS's own reader (`telltale-store`, pinned to the release in `Cargo.toml`).
- Re-encodes the kept rows column by column with the same layout as the server's writer: same header (node, hour, part), same block boundaries and row order. The name and client dictionaries are rebuilt from the kept rows only, so a removed name leaves nothing behind in the file.
- Decodes the new bytes again and checks they hold exactly the kept rows before replacing the file (temporary file, then `rename`). A file left with no rows is deleted.

Segment format version 1, as written by TelltaleDNS 0.11.0. Bump the tag in `Cargo.toml` together with the server.

## Build

```sh
cargo test --release
# Static binary, runs in a distroless or busybox container
RUSTFLAGS='-C target-feature=+crt-static' cargo build --release --target x86_64-unknown-linux-gnu
```

## Usage

```sh
qlog-scrub find <text> <dir>        # distinct names containing <text>, with row counts
qlog-scrub scan <domain> <dir>      # files with rows for <domain>, dry run
qlog-scrub rewrite <domain> <dir>   # rewrite those files without them
qlog-scrub roundtrip <dir>          # re-encode every file unchanged and compare (encoder check)
```

`<dir>` is searched recursively for `*.seg` files, so it can be the data directory's `qlog` or `qlog-nodes`.

Run `roundtrip` on a copy of the real data first: it proves every file re-encodes to the same rows with this build.

## On Kubernetes

The controller image is distroless, so attach a debug container sharing its process namespace, running as the same user, and reach the volume through `/proc/1/root`:

```sh
kubectl -n telltaledns debug telltaledns-0 --target=telltale --container=scrub \
  --image=busybox --profile=restricted --custom=uid-65532.json -- sleep 3600
kubectl -n telltaledns exec -i telltaledns-0 -c scrub -- sh -c 'cat > /tmp/qlog-scrub && chmod 755 /tmp/qlog-scrub' \
  < target/x86_64-unknown-linux-gnu/release/qlog-scrub
kubectl -n telltaledns exec telltaledns-0 -c scrub -- \
  /tmp/qlog-scrub scan example.org /proc/1/root/var/lib/telltale/qlog-nodes
```

`uid-65532.json` sets `securityContext.runAsUser` and `runAsGroup` to the server's user (65532 in the Helm chart), so the rewritten files keep their owner.

## What it does not cover

- `rollups.db` per-hour top lists (`hour_top`, `hour_latency` tables): check them for the name and delete those rows if present.
- The current hour's top lists and other in-memory windows: restart the node after the rewrite.
- Parts still buffered on shipping nodes (at most `[telemetry.ship] interval_secs`), and volume backups or snapshots.
