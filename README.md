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

## Requirements

- Go 1.27 or newer
- Podman with rootless support
- Network access for the first image build (to download software packages)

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

## License

This project is released under the AGPL-3.0-only license.

See [LICENSE.txt](LICENSE.txt) for the full license text.
