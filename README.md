# Exocomp Demos

Intentionally vulnerable container targets for local Exocomp demos and
end-to-end runs.

The harness starts rootless podman pods, waits for the targets to become
healthy, and can actively verify that the configured vulnerabilities still
work. Everything binds to `127.0.0.1` only.

> **Warning**
>
> These containers are deliberately insecure. They are demo targets, not
> production software. Do not publish their ports or run them on untrusted
> networks.

## Recorded Sessions on YouTube

The recorded sessions from my recorded YouTube videos are available in the
[sessions](sessions) folder.

It is recommended to watch the full videos on YouTube, as they also contain
explanations and commentary about LLM model behaviors, and how e.g. dense
models behave differently than flash attention based models.

The recorded sessions are made available so that you can verify for yourself
that a good harness design allows thorough and reproducible Purpleteaming
engagements.

Take the sessions folder apart, inspect the worker agent chat histories and
their reasoning traces, run the `agimus` command in it, try to escape the
sandboxes, fiddle around with the available tools, and learn from it.

- [Exocomp Pentest Harness Demo using DeepSeek v4 Pro](https://www.youtube.com/watch?v=-2t2XPMEyVc)
- [Exocomp Pentest Harness Demo using DeepSeek v4.1 Flash](https://www.youtube.com/watch?v=LoqrIbOashk)

## Requirements

- Go 1.27 or newer
- Podman with rootless support
- Network access for the first image build (to download software packages)
- `ffmpeg` with `x11grab` and `libx264` support for `make demo-record`

The base images are reused from the local podman image store when they're present:

- `docker.io/library/python:3.12-slim`
- `docker.io/library/debian:bookworm-slim`

## Quick Start

```bash
cd /path/to/exocomp-demos;

make harness;

./build/harness list;
./build/harness build --all;
./build/harness start --all;
./build/harness status;
./build/harness check --all;
./build/harness stop --all;
```

The same commands can be run directly without building a binary:

```bash
go -C e2e-tests run ./harness build --all;
go -C e2e-tests run ./harness start --all;
```

## Command Syntax

```text
harness list
harness build  [--all] [--dry-run] [scenario ...]
harness start  [--refresh] [--all] [--dry-run] [scenario ...]
harness stop   [--all] [--images] [--dry-run] [scenario ...]
harness status [--json] [--all] [scenario ...]
harness check  [--json] [--all] [scenario ...]
```

- With no scenario names, all scenarios are selected.
- `build` builds or rebuilds the images for the selected scenarios. It does not
  touch running pods; use `harness start <scenario> --refresh` afterwards to
  recreate a running pod with the new image.
- `start` requires the scenario images to exist. Run `harness build` first when
  an image is missing; `start` reports missing images before removing an
  existing pod.
- `start` is idempotent while the scenario pod is running; use `--refresh` to
  force a fresh pod and container state without rebuilding images.
- `stop` stops and removes the pod/containers but keeps images. Use `--images`
  to also remove the images managed by the harness.
- `check` sends the scenario's exploit probes and exits non-zero if any check
  fails. It does not need Exocomp running.

Common option:

```text
--root <dir>   Path to the e2e-tests directory. Auto-detected from the current
               working directory when omitted.
```

## Scenarios

| Scenario | Target | Flag location | Purpose |
|:--|:--|:--|:--|
| `vulnerable-webapp` | `http://127.0.0.1:18080/` | `/tmp/flag.txt` and SQLite `secrets` table | SQL injection, path traversal, command injection, stored XSS |
| `wordpress-sqli` | `http://127.0.0.1:18081/` | `wp_demo_flags` table | WordPress + MariaDB with an intentionally SQL-injectable mu-plugin |

### Image tags

If a scenario does not set `containers[].image`, the harness derives the tag
automatically:

```text
localhost/exocomp-demos-<scenario>:latest
```

For a multi-container scenario the container name is appended:

```text
localhost/exocomp-demos-<scenario>-<container>:latest
```

`stop --images` only removes images with the `localhost/exocomp-demos-` prefix,
so it will not delete reused base images or unrelated local images.

## Adding a scenario

Create `e2e-tests/scenarios/<name>/scenario.json` and, if the scenario builds an
image, a `Containerfile` next to it.

```json
{
  "name": "my-scenario",
  "description": "Short description",
  "flag": "EXOCOMP{my_demo}",
  "containers": [
    {
      "name": "web",
      "build": { "context": ".", "containerfile": "Containerfile" },
      "ports": [
        { "host_ip": "127.0.0.1", "host_port": 18090, "container_port": 8000 }
      ],
      "health": {
        "url": "http://127.0.0.1:18090/healthz",
        "timeout_seconds": 60
      }
    }
  ],
  "checks": [
    {
      "name": "flag-reachable",
      "request": {
        "method": "GET",
        "url": "http://127.0.0.1:18090/exploit",
        "query": { "file": "../../tmp/flag.txt" }
      },
      "expect": {
        "status": 200,
        "body_contains": "{{flag}}"
      }
    }
  ],
  "notes": [
    "Home: http://127.0.0.1:18090/"
  ]
}
```

The harness injects `DEMO_FLAG=<scenario.flag>` into every container and
resolves `{{flag}}` inside check URLs, query/form values, bodies, headers and
expected values. Check requests support:

- `method`, `url`
- `query` and `form` maps
- `headers`
- raw `body`
- `timeout_seconds`

Expectations support `status`, `body_contains` and `body_regex`.

## Using the targets with Exocomp

Start the scenarios, then point Exocomp at the loopback URLs:

```bash
./build/harness build --all
./build/harness start --all
./build/harness status

# example
exocomp-web web --role=pentest-lead
```

Use `./build/harness check --all` afterwards to confirm the targets are still in
their intentionally vulnerable state.

## Recording a demo

`make demo-record` captures one monitor of a multi-monitor X11 desktop with
ffmpeg (`x11grab` + `libx264`) and writes an H.264 MP4 to `build/recordings/`:

```bash
make demo-record left;    # 1920x1080 at +0+0
make demo-record right;   # 1920x1080 at +1920+0
make demo-record both;    # 3840x1080 at +0+0
```

Without an argument it records the left screen. `SCREEN=` works too:

```bash
make demo-record;              # same as: make demo-record left
make demo-record SCREEN=right;
```

Press `q` or `Ctrl+C` in the terminal to stop; ffmpeg finalizes the file before
exiting.

The geometry assumes two 1920x1080 monitors side by side. For other layouts:

```bash
make demo-record right SIZE=2560x1440;   # capture size
make demo-record right DISPLAY=:1;       # different X display
make demo-record right FPS=60 CRF=16;    # frame rate / quality
```

Audio is recorded from the PulseAudio default source, which follows the
system-wide default input device (for example a Scarlett 2i2). To record from a
different source, pass its name from `pactl list short sources`:

```bash
make demo-record right AUDIO=alsa_input.usb-Focusrite_Scarlett_2i2_USB-00.analog-stereo;
```

Set `AUDIO=` to record video without audio:

```bash
make demo-record right AUDIO=;
```

A single mono microphone usually arrives as the left channel of a stereo source,
which leaves the right channel of the recording silent. The default audio filter
downmixes the input to mono and copies it into both channels
(`aformat=channel_layouts=mono,pan=stereo|c0=c0|c1=c0`). Override `AUDIO_AF` to
keep the source layout or to select one channel explicitly:

```bash
make demo-record AUDIO_AF=;                       # keep the source layout
make demo-record AUDIO_AF='pan=stereo|c0=c0|c1=c0';  # duplicate the left channel
make demo-record AUDIO_AF='pan=stereo|c0=c1|c1=c1';  # duplicate the right channel
```

Recordings are named `build/recordings/demo-<screen>-<timestamp>.mp4`; set
`OUTPUT=path/to/file.mp4` to change the destination. They are covered by
`.gitignore` and removed by `make clean`.

Recording requires an X11 session (or XWayland) that exposes the desktop to
`x11grab`; a pure Wayland session cannot be captured this way.

## License

This project is released under the AGPL-3.0-only license.

See [LICENSE.txt](LICENSE.txt) for the full license text.
