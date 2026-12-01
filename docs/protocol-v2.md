# Protocol v2: chunked, resumable transfers

Protocol v2 makes very large transfers practical. The sender splits the file
into fixed-size chunks and hashes each one; the receiver verifies every chunk
as it arrives, records verified chunks on disk, and resumes from them after
any failure, including a restart of either process. Identity, authorization,
and browser defenses are the same as in the encrypted mode and apply to every
endpoint. v2 is the only plaintext protocol; the whole-file protocol v1 was
removed.

Implementation: `internal/transfer/v2.go` (sender) and
`internal/transfer/v2_receive.go` (receiver).

The endpoints below are the **plaintext** form, served only with `--plaintext`.
By default the same chunking, manifest, root and resume state are carried by
the end-to-end encrypted endpoints under `/e2e/{offer}/` (`hello`, `confirm`,
`manifest`, `chunks?first=&last=`, `ack`), described in
[e2e-encryption.md](e2e-encryption.md). There, chunks are requested by index,
and each comes back as one sealed message, instead of by byte range. Both modes
share the receiver's resume files.

## Offer

`GET /v2/offer` returns, after the gates (browser guard, then exact-node
`WhoIs` check):

```json
{"version":2,"id":"<64 hex>","name":"disk.img","size":107374182400,
 "chunk_size":8388608,"hash":"sha256","root":"<64 hex>"}
```

| Field | Meaning | Receiver check |
| --- | --- | --- |
| `version` | `2` | exactly 2 |
| `id` | random 256-bit offer token, new per sender process | 32 bytes of hex |
| `name` | base file name | `validName` |
| `size` | bytes | `0 <= size <= --max-bytes` |
| `chunk_size` | bytes per chunk; the last chunk may be shorter | power of two, 64 KiB to 64 MiB |
| `hash` | chunk hash algorithm | exactly `sha256` |
| `root` | hash binding the manifest (below) | 32 bytes of hex |

Chunk count is `ceil(size / chunk_size)` and must not exceed 2^22. The
sender uses 8 MiB chunks and doubles the size until the count is at most 2^20,
so a 1 TiB file has 131,072 chunks and a 4 MiB manifest. The largest file v2
accepts is 2^22 × 64 MiB = 256 TiB.

## Manifest and root

`GET /v2/manifest/{id}` returns `count × 32` bytes: the SHA-256 of each chunk
in order, with an exact `Content-Length`.

```
root = SHA-256("tailbeam/v2 root\0" || uint64be(size) || uint64be(chunk_size) || manifest)
```

Binding `size` and `chunk_size` prevents a manifest from being reinterpreted
under other chunk boundaries. The receiver rejects a manifest whose length is
not exactly `count × 32` or whose root differs from the offer.

The sender hashes chunks in parallel (up to `min(GOMAXPROCS, 8)` workers,
cancellable) before it listens, and rejects the file if its size or
modification time changed while hashing. The root is deterministic: the same
file produces the same root after a sender restart.

For files of 256 MiB or more, the sender caches the manifest in the user cache
directory (`$XDG_CACHE_HOME/tailbeam/manifests` on Linux, private files in a
0700 directory, entries unused for 30 days are pruned). An entry is keyed by
device, inode, size, mtime, ctime and chunk size. Any write to the file changes
its ctime, which ordinary tools cannot set back. A restarted sender, or a
repeat send of the same file, then starts in well under a second: 1 GiB took
13.6 s to hash on a Celeron N3160 and 0.08 s from the cache. A stale or
tampered entry cannot make a receiver accept wrong data: the receiver checks
every chunk against the manifest and refuses the file. `send --no-cache`
skips the cache. Linux and macOS only; elsewhere the file is always hashed.

### Why SHA-256 and not BLAKE3

Chunk-level parallelism removes the single-core bottleneck of a whole-file hash:
SHA-256 with SHA-NI runs at about 0.9 GB/s per core on a low-power Intel N100,
so 4 to 8 workers keep pace with fast disks and the network. Staying with the
standard library avoids a new dependency in a security tool and keeps Go's
FIPS-capable crypto. The `hash` field allows `blake3` to be added later
without changing the protocol.

CPUs without SHA extensions are much slower: a Celeron N3160 (a busy
Proxmox host in testing) hashes about 42 MB/s per core. The receiver
therefore hashes on every stream in parallel (see Receiver), and hashes each
byte once. In a live test against that host, skipping the receiver's hash
entirely made no measurable difference once two streams were used: the
host's `tailscaled` was the limit. BLAKE3 stays deferred.

## File reads and Range

`GET /v2/file/{id}` returns the whole file (200) or, with exactly one range
`Range: bytes=first-[last]`, that range (206, `Content-Range: bytes first-last/size`).
`last` past the end is clamped. Suffix ranges (`bytes=-n`), multiple ranges,
whitespace, signs, `first >= size`, and any range on an empty file return 416.

The receiver splits the missing chunks into segments of consecutive chunks (at
most 64 MiB, and small enough that every stream gets a share), requests each
segment as one range, and requires the exact `Content-Range` and
`Content-Length` it asked for. `--streams` (default 2, at most 8) segments are
in flight at once, each on its own connection.

Reads are not serialized behind the offer lock: up to 8 manifest or
file requests may run at once (more get 429), and only `ack` takes the lock.
Each write extends a one-minute write deadline, so a stalled peer releases its
slot instead of blocking retries until TCP gives up.

`POST /v2/ack/{id}` completes the offer (204); every later request gets 410,
and the sender closes its listener at once. How the receiver treats each ack
reply is in [how-it-works.md](how-it-works.md#publishing-the-file).

## Receiver state and resume

For sender stable ID `S` and file name `N`, with
`k = hex(SHA-256(S || 0x00 || N)[:16])`, the receiver keeps two files in the
output directory, both mode 0600, and holds a lock file while it runs:

* `.tailbeam-v2-<k>.part`: the file, preallocated as a sparse file of `size` bytes.
* `.tailbeam-v2-<k>.state`: JSON `{version, sender, name, size, chunk_size, root}`,
  written once when the partial file is created. It names the offer the
  partial file belongs to; it does not record which chunks are present.
  (State files from earlier builds also carry a `done` bitmap, which is
  ignored.)
* `.tailbeam-v2-<n>.lock`, with `n = hex(SHA-256(N)[:16])`: locked (flock on
  Unix, an unshared handle on Windows) before the receiver checks the
  destination or touches either file, and removed when the receive ends. A
  second receive of the same name into the same directory fails at once. If
  the filesystem cannot lock (for example NFSv3 without a working lockd), the
  receive fails; mount it with `local_lock=flock` or receive to a local disk.
  `local_lock=flock` (and `nolock`) lock only on that NFS client, so the lock
  protects receives on one host only. Receives of the same name from two hosts
  into one shared export are not protected and can remove each other's partial
  file; this is a known limit.

The key uses the sender's identity and file name, not the offer ID or root, so a
rerun finds the previous attempt even after the sender restarts or the source
changes. The state is reused only if every field matches the new offer. If
anything differs (for example a new root because the source changed), both files
are removed and the download starts over. Symlinks at either path are removed,
never followed, and the partial file is created with `O_EXCL`.

For each chunk, the receiver writes the bytes into the partial file at the
chunk's offset while hashing them, and compares the hash with the manifest
before the stream moves on. Nothing is synced or recorded during the transfer.

On resume, the receiver re-reads the partial file and keeps every chunk whose
bytes hash to the manifest entry; it fetches the rest. On Linux it asks the
filesystem for the file's data regions (`SEEK_DATA`/`SEEK_HOLE`) and reads
only chunks that overlap them, so never-written ranges cost nothing; elsewhere
it re-hashes every chunk. Acceptance is by hash alone, so it does not matter
which writes reached the disk before a crash or `SIGKILL`: anything that
survived and is correct is kept, and anything torn or corrupted is fetched
again. Earlier builds instead synced the file and wrote a bitmap of verified
chunks every 256 MiB or 10 seconds. That cost about 25% throughput on ZFS and
lost everything written since the last checkpoint.

Failures: a broken connection, a short body, or no bytes for `--idle-timeout`
(default 5 minutes from the CLI, one minute for the library default) ends that
stream's request, and its unfinished chunks go back on the queue. A stream
retries at once after a request that made progress. Requests without progress
back off 2 and then 4 seconds; the third consecutive one (across all streams)
stops the download. A chunk that keeps failing its hash (for example a source
modified in place) ends the download with an error naming it. Cancellation
leaves the partial files in place; `receive` again with the same sender and
output directory resumes.

## Publication

When every chunk is present, every byte of the partial file has been hashed
against the manifest exactly once: either as it was written in this run, or
as it was read back when resuming. There is no separate pass over the whole
file. Such a pass would mostly have read the page cache, not the disk, so it
did not meaningfully protect against disk faults, and it cost a full extra
SHA-256 pass (about 6 seconds per GiB on four N3160 cores). Then:
`fsync`, then `link(part, dest)` (atomic, never replaces), remove the state and
partial names, `fsync` the directory (not on Windows), then `POST /v2/ack/{id}`.

## Security analysis

* **Gates:** every v2 request passes the browser guard and exact-node
  `WhoIs` check before any metadata, manifest or byte is returned. The client
  dials only the pinned address and verifies the sender on every TCP connection.
* **What chunk hashes protect:** source changes during or between transfers,
  disk faults on either side, resume bookkeeping errors, and a wrong or
  stale partial file. WireGuard already authenticates packets in transit.
* **What they do not protect:** the manifest and root come from the sender over
  the same channel, so they prove consistency with the sender's claim, not the
  sender's honesty.
* **Hostile offers:** chunk size and count are bounded, so an authenticated
  but hostile sender can make the receiver hold at most a 128 MiB manifest
  (plus one byte per chunk of bookkeeping), and write at most `--max-bytes`.
  `size` is checked against `--max-bytes` before anything is allocated.
* **Local files:** resume files are private (0600, permission-checked on
  reuse, regular files only) and live in the output directory, which the model
  already requires to be trusted. Two concurrent receives of the same name
  from the same sender into one directory are unsupported; they may interfere
  and fail, and a chunk overwritten by the other attempt after it was verified
  could be published. Another user cannot cause this: the files are private.
* **No downgrade:** there is no older protocol to fall back to. Encrypted and
  plaintext modes never fall back to each other: a sender answers unknown paths
  with `X-Tailbeam-Mode`, and a receiver in the other mode stops with an error.

## Compatibility

* Default (encrypted) senders and receivers interoperate only with each other,
  and `--plaintext` senders and receivers only with each other.
* Protocol v1, a whole-file transfer without resume, was removed after
  v0.1.0. The `--v1` flag is gone, and a plaintext receiver no longer falls
  back to `/v1/offer`.

## Deferred

* zstd compression per chunk, negotiated through `Accept-Encoding`. Measured on
  a 57 MB sample of a Proxmox host's logs on a Celeron N3160: `zstd -1` ratio
  15.6×, compression 160 MB/s, decompression 440 MB/s (one core). Against a
  link and receiver that top out near 25–60 MB/s, that would multiply
  throughput for logs, dumps and text, and do nothing for media or
  already-compressed archives. It is not a small change:
  - **Framing:** plaintext v2 serves raw byte ranges, so it would need
    per-chunk framing like the encrypted mode, plus a raw/compressed flag per
    chunk so incompressible chunks are sent as is.
  - **Lengths:** responses would lose their up-front `Content-Length`.
  - **Leakage:** in encrypted mode, compressed sizes leak how compressible each
    chunk is, so it should be opt-in there.
* Delta transfer against an existing receiver file (`--base`), likely with
  content-defined chunking.
* Streaming mode for unknown sizes (stdin, on-the-fly archives) and directories.
