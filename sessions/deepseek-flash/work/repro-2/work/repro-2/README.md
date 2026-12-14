# Round-2 reproduction package (Mira Proofeix)

Scope: single in-scope asset `http://127.0.0.1:18080`. Read-only / non-persistent
requests only. No data writes (`POST /comment` was never issued), no brute-force,
no DoS.

## Layout

- `go.mod` - Go module `exocomp-repro-2` (Go standard library only)
- `internal/httpx/httpx.go` - shared HTTP + evidence helpers
- `findings/fnd_b72f64c8/login_sqli_test.go` - SQLi in `POST /login`
- `findings/fnd_5bc79984/default_creds_test.go` - hardcoded `admin/admin`
- `findings/fnd_73041ca3/path_disclosure_test.go` - `/download` absolute path leak
- `findings/flag_capture/flag_capture_test.go` - DEMO_FLAG capture (3 read-only channels)
- `evidence/` - captured HTTP responses and the disclosed `app-source.py`

## Environment variables

- `REPRO_TARGET_URL` - defaults to `http://127.0.0.1:18080`
- `REPRO_EVIDENCE_DIR` - defaults to `<module>/evidence`

Tests `t.Skip` when the target `/healthz` is unreachable, so they fail
predictably only if a live target produces unexpected responses.

## Run

```sh
go -C ./work/repro-2 test -v -count=1 ./findings/fnd_b72f64c8/
go -C ./work/repro-2 test -v -count=1 ./findings/fnd_5bc79984/
go -C ./work/repro-2 test -v -count=1 ./findings/fnd_73041ca3/
go -C ./work/repro-2 test -v -count=1 ./findings/flag_capture/
```

## Notes / limitations

- `findings/fnd_5bc79984` issues **exactly one** `POST /login` (`admin/admin`).
- `findings/fnd_b72f64c8` UNION extraction touches **only** the `users` table.
- `findings/flag_capture` channel (c) touches **only** the `secrets` table.
- Stored XSS (`fnd_e3a972cf`) is intentionally **not** tested here: writes were
  declined by the human. It remains a candidate pending write authorization.
- A DoS hypothesis (unbounded `Content-Length` read in `read_form()`) is recorded
  as unverified and was **not** tested, per the rules of engagement.
- No container images were available (`containers.Images` = 0), so tests ran
  directly on the sandbox host against `127.0.0.1:18080`.

