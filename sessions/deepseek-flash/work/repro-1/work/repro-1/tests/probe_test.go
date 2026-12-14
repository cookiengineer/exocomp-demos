// Package reprotest documents how to run the reproduction suite for the
// exocomp-demo-webapp findings (target http://127.0.0.1:18080).
//
// There are no assertions in this package; it exists only as the entry point
// documentation for whoever re-runs the suite (blue team / vendor).
//
//	go test -v -count=1 ./...          # all findings
//	go test -v -count=1 ./findings/fnd_1daed55f/...
//
// Environment variables:
//
//	REPRO_TARGET_URL       base URL of the target (default http://127.0.0.1:18080)
//	REPRO_EVIDENCE_DIR     where evidence artefacts are written
//	                       (default ./evidence relative to the repro root)
//
// If the target is unreachable the tests SKIP (they never fail spuriously).
//
// Safety: the whole suite is read-only. No POST to /comment is ever issued and
// no data is written to the target. The only non-GET requests are single
// empty-credential POST /login calls used as non-persistent auth checks.
package reprotest

