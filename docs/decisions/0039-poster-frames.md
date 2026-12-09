# 0039: Poster frames for H.264 video

- **Status:** accepted
- **Date:** 2026-12-08
- **Refines:** 0029 (*Dimensions, durations and thumbnails*: "No poster
  frames yet"; *Later PRs*)
- **Approved:** Joe, 2026-12-08: "Yes, use openh264".

## Problem

§5.8 *Thumbnail* lets a provider generate an attachment's thumbnail
"from the stored bytes". Since 0029 we do that for large images, but a
video got a thumbnail only if its uploader sent one. A client showing a
video in a message then has nothing to draw until the user presses play.

Making one means decoding video, and a video decoder is a large body of
C or C++ fed bytes chosen by whoever uploads. The image and audio
parsers we already run on uploads are pure Rust; a decoder is not. A
crash, a hang or a runaway allocation in it must not take down the
server or hold a request.

## Design

### The seam

`media::poster::PosterDecoder` (`src/media/poster/mod.rs`):

- `covers(mime)`: whether it reads that type at all. A video it does not
  cover costs nothing: no probe slot, no process.
- `first_frame(mime, bytes)`: the video's first picture as 8-bit RGB
  (`Frame`), or nothing.

Probing (`Media::probe`, `src/media/probe.rs`) calls it only when the
upload is `video/*` and the uploader sent no `thumbnail` part, and only
through the trait. The frame is then scaled and encoded by the image
thumbnails' own code (`thumbnail::from_frame`): fit within 480 × 480,
keeping its shape, as a JPEG of quality 82. Two rules of image
thumbnails do not apply: a frame already within 480 pixels is kept (a
video is no preview of itself), and it is kept even when it is larger
than the video file. It is stored and charged to the uploader like any
thumbnail.

When the decoder yields nothing, whatever the reason, the upload goes on
as before this decision: the uploader's `thumbnail` part if there was
one, otherwise no thumbnail. An upload never fails for want of a poster
frame.

The decoder is chosen when the state is built
(`AppStateBuilder::poster_decoder`); replacing OpenH264 with something
else (see *Upgrade path*) is a new `PosterDecoder`, with no change to
the upload paths.

### The worker

`media::poster::ProcessPoster` (`src/media/poster/process.rs`) runs the
server's own executable again, as
`re-ofscp --poster-frame-worker <max input> <max memory> <max cpu>`.
`main` checks for that flag before it builds a runtime, logging or
configuration, and hands over to `media::poster::worker`. There is no
second binary to build, ship or keep in step: jkbase's buildpack
launches the workspace's single binary, and the worker is that binary.
On Linux the program is `/proc/self/exe`, which the kernel resolves
at each spawn to the file the server was started from, so replacing the
binary in place cannot change what runs as the worker; elsewhere it is
`std::env::current_exe()`. Tests pass `env!("CARGO_BIN_EXE_re-ofscp")`,
since their own executable is the test harness.

One child per video:

| Limit | Value | Where |
|---|---|---|
| Input | 64 MiB (`MAX_INPUT`). A larger video is not sent, and the child refuses more than its cap too. | both |
| Wall clock | 10 s (`TIMEOUT`), start to exit; the child is killed and reaped after it. | server |
| Address space | 1 GiB (`RLIMIT_AS`, `MAX_MEMORY`). | child |
| CPU time | 10 s (`RLIMIT_CPU`; SIGXCPU, then SIGKILL a second later). | child |
| Core dumps, file writes | none (`RLIMIT_CORE` 0, `RLIMIT_FSIZE` 0). | child |
| New processes and threads | none (`RLIMIT_NPROC` 0: the count is the uid's, so 0 refuses this process any `fork` or `clone`; the kernel ignores it for root). | child |
| Reply | at most a 480 × 480 frame plus 13 bytes (`wire::MAX_REPLY`, 691,213 bytes); the server reads no more. | server |
| Environment | empty (`env_clear`), working directory `/`, stderr discarded. | server |
| At once | counted under the probes' semaphore (`PROBES_AT_ONCE`, 2). | server |

Why these:

- **A process, not a thread.** Only a process boundary survives a
  segfault, an abort, or a decoder that ignores every bound. The
  operating system enforces the memory and CPU limits, so they hold
  whatever the C++ does.
- **The child limits itself, first thing**, through the `rlimit`
  crate's safe `setrlimit`, before it reads a byte. That needs no
  `unsafe` `pre_exec` hook in the server. A child that cannot set its
  limits exits without reading the video.
- **1 GiB of address space** covers the binary's own mappings (tens of
  MiB), the video (up to 64 MiB) and the largest picture we decode
  (8192 × 8192, 96 MiB as YUV and 192 MiB as RGB). Address space is not
  resident memory: a typical frame uses a few MiB.
- **64 MiB of input**, above the 25 MiB default upload limit. A provider
  that raises `MEDIA_MAX_UPLOAD_BYTES` past it gets no poster frames for
  the larger videos rather than larger workers. The whole file is sent
  because an MP4's index (`moov`) may sit after its media.
- **The child shrinks the frame** to a thumbnail's size before replying,
  so the server never holds a full-size picture made from untrusted
  bytes, and the reply has a small fixed bound.
- **The demuxer runs in the child too.** `mp4parse` is memory-safe Rust,
  but it can still panic or allocate in proportion to a hostile header;
  the child's limits cover that as well.
- **The slot stays taken until the child ends**, as a probe's does
  (0029 *Limits*): the work runs in its own task, so a dropped request
  does not free the slot while a worker still runs. The timeout bounds
  how long that is.

A child that cannot set its limits exits with `EXIT_LIMITS`, and the
server logs that at error level ("could not set resource limits"),
since no video will get a poster frame until the host is fixed.

**Limits of the isolation.** These limits bound what a misbehaving
decoder costs; they do not confine one that an attacker has taken over.
Code running inside openh264 still runs as the server's uid, with the
server's view of the filesystem and network. It could, for example,
read `/proc/<ppid>/environ`, where jkbase passes the server's secrets:
`env_clear` empties only the child's own environment. The follow-ups
that would close this are a seccomp filter allowing little beyond
`read`, `write` and `exit`, `no_new_privs`, user, mount and network
namespaces, or making the server non-dumpable (`PR_SET_DUMPABLE` 0),
which makes its `/proc` files unreadable to other processes of its uid.

The reply (`src/media/poster/wire.rs`): `RPF1`, then `0x00` for no
frame, or `0x01`, width and height (big-endian `u32`, each 1 to 480),
then exactly width × height × 3 bytes of RGB. Anything else (a short or
long reply, a frame over 480, a bad tag) is refused, as is any reply
from a child that exits unsuccessfully.

### When the worker cannot start

The server may run where it cannot start a copy of itself: no `/proc`,
a sandbox or seccomp filter that forbids `exec`, a process limit, or a
hard `RLIMIT_AS` below the worker's. Then every worker fails the same
way, so failing per upload would only repeat it (`media/poster/outage.rs`):

- Uploads go on, with no poster frame: the uploader's `thumbnail` part,
  or none.
- The first such failure (the worker could not be spawned, or exited
  with `EXIT_LIMITS`) begins an *outage*. It is logged once: at warn for
  a spawn failure, at error for refused limits.
- During an outage no worker is started. After `RETRY_AFTER` (five
  minutes) the next video tries one; if it fails again, that is logged at
  debug and the hold-off starts over. So a host that never allows it
  costs one failed spawn per five minutes, not one per upload.
- A worker that starts and takes its limits ends the outage (logged at
  info), whatever it then decodes.
  Only one set going after the outage began counts: a worker already
  running when another failed to start does not end that outage.
- A spawn that fails for a passing reason (`EAGAIN` or `EMFILE` under
  load) also begins an outage, so a load spike can cost five minutes of
  poster frames. That is accepted: the failure is logged, uploads are
  unaffected, and telling a passing failure from a lasting one is not
  reliable.

Tests: `uploads_go_on_without_poster_frames_while_no_worker_can_start`
(`tests/media_poster.rs`); the outage tests in `tests/poster_worker.rs`
(the hold-off, the retry after it, a worker that starts and then fails
or replies, refused limits, and a video over the input cap), one
behaviour each; and the unit tests in `media/poster/outage.rs`.

### Decoding

In the child (`src/media/poster/h264.rs`, `annexb.rs`):

1. `mp4parse` reads the MP4 or QuickTime header (`video/mp4`,
   `video/quicktime`, `video/x-m4v`, the types `ProcessPoster` covers).
   The first video track whose first sample entry is `avc1` or `avc3`
   with an `avcC` record is used, if it declares at most 8192 pixels a
   side.
2. Its first sync sample (`stss`; the first sample when there is none)
   is located from `stsc`, `stco`/`co64` and `stsz`, every step checked
   against the file.
3. The sample's length-prefixed NAL units (1, 2 or 4 bytes) become
   Annex B, led by the `avcC` record's SPS and PPS so the keyframe
   decodes alone. An `avc3` track's in-band parameter sets come along
   with the sample.
4. OpenH264 decodes it (flushing if it held the picture back), and the
   I420 picture is converted to RGB.

**Coverage: H.264 only.** WebM and Matroska (VP8, VP9, AV1), HEVC, AV1
or MPEG-4 Part 2 in MP4, and fragmented MP4 (whose samples live in
`moof`, not the sample tables) give no frame, and keep the uploader's
`thumbnail` part as before. H.264 in MP4 is what phones, browsers'
`MediaRecorder` on Safari, and most screen recorders produce; WebM from
Chrome and Firefox's `MediaRecorder` is the main gap, and clients
uploading it should keep sending a `thumbnail` part.

**Why `mp4parse`.** It is Mozilla's MP4 parser, the one Firefox ships
and fuzzes against hostile files, written in safe Rust with fallible
allocation, and it reads `avc3` and `stss`. Symphonia, already a
dependency for durations, also demuxes MP4, but at 0.6 it reads only
`avc1` and ignores `stss`, so it cannot say which sample is a keyframe.
The `mp4` crate is less hardened and less maintained. `mp4parse` is
MPL-2.0, a file-level copyleft that asks nothing of us while we use it
unmodified.

**Why OpenH264.** It is a small, single-purpose, maintained decoder
(Cisco's, used by Firefox and WebRTC), and the `openh264` crate builds
it from source with no system library. Joe approved it on 2026-12-08.

### Building it

- **Built from source**, with the `openh264` crate's `source` feature
  only. Its `libloading` feature, which downloads Cisco's prebuilt
  binary at run time, is off.
- **A C++ compiler is required** (the `cc` crate, `c++`); no clang,
  bindgen or CMake (the bindings are pregenerated), so
  `scripts/check-builds-without-clang.sh` still passes. GitHub's
  runners have g++. jkbase's Rust build image has `build-base`, which
  brings gcc, g++ and `libstdc++-dev`; the binary then links
  `libstdc++` dynamically, which the Rust buildpack ships in the app
  layer with the rest of its native-library closure.
- **No assembler.** OpenH264's build uses `nasm` for its x86 SIMD when
  it finds one and silently skips it when not, so the same commit would
  build different decoders on a developer's machine, GitHub's runners
  and jkbase (which has no `nasm`). `.cargo/config.toml` sets
  `OPENH264_NO_ASM=1`, so every build compiles the portable C++ only. One
  frame per upload does not need SIMD.
- **To check on the first deploy:** that the jkbase runtime lets the
  server start a child process of its own executable, and that the
  poster test upload gets a thumbnail.

### The patent note

H.264 is covered by patents licensed through a pool (Via LA, formerly
MPEG LA). Cisco pays the royalties for **the OpenH264 binaries it
distributes**, and only those: a binary downloaded from Cisco at run
time is covered. OpenH264 built from source, as here, is not. A provider
running this build decodes H.264 without that coverage. Decoding one
frame per upload on our own server is the case Joe approved with this
known; a provider for whom it matters can drop the decoder
(`poster_decoder(None)`), and uploads then keep only their uploaders'
thumbnails.

## Upgrade path: ffmpeg

The seam exists so that a broader decoder can replace OpenH264 without
touching the upload paths. The likely one is **ffmpeg**, which would add
WebM (VP8, VP9, AV1), HEVC and the rest. It is not a crate to build
from source in jkbase's Rust buildpack, so it would mean building the
server with a Dockerfile builder that installs ffmpeg (or `libav*`) in
the image, then a `PosterDecoder` that runs `ffmpeg` (or a worker linked
to it) under the same process model: same limits, same reply, same
fallback. That moves the patent question from OpenH264 to the codecs
ffmpeg is built with.

## Testing

- **Unit:** the Annex B conversion and `avcC` parsing (every truncation,
  bad lengths), the reply's framing (round trip, every truncation,
  trailing bytes, oversize frames), the worker's argument parsing, and
  decoding the fixture in process, including scrambled slices.
- **`tests/poster_worker.rs`:** the real binary as a worker: an H.264 MP4
  gives a 480 × 270 frame; MPEG-4 Part 2, WebM, garbage and a cut file
  give none; the input cap on both sides; a 16 MiB address-space cap
  stops the decode (and the limits themselves were set); bad arguments.
  Stand-in workers (`tests/fixtures/poster/*.sh`) that hang (killed and
  reaped at the timeout: its pid is gone from `/proc`), flood
  stdout, reply short, or fail after replying all give no frame.
- **`tests/media_poster.rs`:** `POST /api/media` of the H.264 fixture
  stores a 480 × 270 JPEG thumbnail charged to the uploader; the
  uploader's own thumbnail wins; WebM keeps the uploader's thumbnail or
  has none; a cut or scrambled H.264 file is stored without one.
- **Fixture:** `tests/fixtures/media/clip-h264.mp4`, 640 × 360, one
  second, H.264 High profile, made with
  `ffmpeg -f lavfi -i testsrc=size=640x360:rate=10:duration=1 -c:v libx264 -preset veryslow -crf 35 -pix_fmt yuv420p -movflags +faststart -an`.
