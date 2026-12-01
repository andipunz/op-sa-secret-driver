package driver

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type permanentErr struct{ msg string }

func (e permanentErr) Error() string   { return e.msg }
func (e permanentErr) Permanent() bool { return true }

// scriptedResolver returns err when set, and value otherwise.
type scriptedResolver struct {
	value string
	err   error
	calls int
}

func (s *scriptedResolver) Resolve(context.Context, string) (string, error) {
	s.calls++
	return s.value, s.err
}

func (s *scriptedResolver) Versions(_ context.Context, refs []string) (map[string]string, map[string]error) {
	res := map[string]string{}
	for _, r := range refs {
		res[r] = "v1"
	}
	return res, nil
}

func newClockedDriver(r Resolver, opts Options) (*Driver, *time.Time) {
	d := New(r, opts, quietLogger())
	now := time.Unix(0, 0)
	d.now = func() time.Time { return now }
	return d, &now
}

var missingReq = Request{SecretName: "app_missing", SecretLabels: map[string]string{"ref": "op://V/missing/password"}}

func TestPermanentFailuresBackOff(t *testing.T) {
	r := &scriptedResolver{err: permanentErr{"no item matched the secret reference query"}}
	d, now := newClockedDriver(r, Options{})

	// A crash-looping task asks every few seconds; only the first request
	// within each backoff interval reaches the resolver.
	for range 5 {
		if res := d.Get(context.Background(), missingReq); !strings.Contains(res.Err, "no item matched") {
			t.Fatalf("expected the original error, got %+v", res)
		}
	}
	if r.calls != 1 {
		t.Fatalf("expected 1 lookup within the first 10s, got %d", r.calls)
	}
	*now = now.Add(10 * time.Second)
	d.Get(context.Background(), missingReq)
	*now = now.Add(10 * time.Second)
	d.Get(context.Background(), missingReq)
	if r.calls != 2 {
		t.Fatalf("expected the backoff to double to 20s, got %d lookups", r.calls)
	}
	for range 20 {
		*now = now.Add(5 * time.Minute)
		d.Get(context.Background(), missingReq)
	}
	if b := d.failures["op://V/missing/password"].backoff; b != 5*time.Minute {
		t.Fatalf("expected the backoff to be capped at 5m, got %s", b)
	}

	// The item appears: a Versions poll that sees it clears the failure.
	r.err, r.value = nil, "s3cr3t"
	d.Versions(context.Background(), VersionsRequest{Secrets: []VersionsSecret{{Name: missingReq.SecretName, Labels: missingReq.SecretLabels}}})
	if res := d.Get(context.Background(), missingReq); string(res.Value) != "s3cr3t" {
		t.Fatalf("expected the item to resolve right after Versions saw it, got %+v", res)
	}
	if len(d.failures) != 0 {
		t.Fatalf("expected a success to clear the failure, got %v", d.failures)
	}
}

func TestOtherFailuresAreNotRemembered(t *testing.T) {
	r := &scriptedResolver{err: errors.New("rate limit exceeded")}
	d, _ := newClockedDriver(r, Options{})
	d.Get(context.Background(), missingReq)
	d.Get(context.Background(), missingReq)
	if r.calls != 2 {
		t.Fatalf("expected non-permanent errors to be left to the resolver, got %d lookups", r.calls)
	}
}

func TestStaleIfError(t *testing.T) {
	req := Request{SecretName: "db", SecretLabels: map[string]string{"ref": "op://V/db/password"}}
	for _, ttl := range []time.Duration{0, time.Minute} {
		r := &scriptedResolver{value: "s3cr3t"}
		d, now := newClockedDriver(r, Options{StaleIfError: true, CacheTTL: ttl})
		d.Get(context.Background(), req)
		*now = now.Add(time.Hour)

		r.err = errors.New("rate limit exceeded")
		if res := d.Get(context.Background(), req); res.Err != "" || string(res.Value) != "s3cr3t" {
			t.Fatalf("ttl %s: expected the stale value, got %+v", ttl, res)
		}

		// Not when the item is gone or access was revoked...
		r.err = permanentErr{"no item matched"}
		if res := d.Get(context.Background(), req); res.Err == "" {
			t.Fatalf("ttl %s: expected a permanent error not to be masked, got %+v", ttl, res)
		}
	}

	// ...not for reuse=false...
	r := &scriptedResolver{value: "otp"}
	d, _ := newClockedDriver(r, Options{StaleIfError: true})
	once := Request{SecretName: "otp", SecretLabels: map[string]string{"ref": "op://V/otp/password", "reuse": "false"}}
	d.Get(context.Background(), once)
	r.err = errors.New("unreachable")
	if res := d.Get(context.Background(), once); res.Err == "" {
		t.Fatalf("expected reuse=false never to be served stale, got %+v", res)
	}

	// ...and not when disabled.
	r = &scriptedResolver{value: "s3cr3t"}
	d, _ = newClockedDriver(r, Options{})
	d.Get(context.Background(), req)
	r.err = errors.New("unreachable")
	if res := d.Get(context.Background(), req); res.Err == "" {
		t.Fatalf("expected an error with StaleIfError off, got %+v", res)
	}
}

func TestMetricsEndpoint(t *testing.T) {
	r := &scriptedResolver{err: permanentErr{"no item matched"}}
	d, _ := newClockedDriver(r, Options{})
	d.Get(context.Background(), missingReq)
	d.Get(context.Background(), missingReq)

	rec := httptest.NewRecorder()
	d.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	for _, want := range []string{"opsa_failure_cache_hits_total 1", "opsa_failing_references 1", "opsa_stale_served_total 0"} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics lack %q:\n%s", want, body)
		}
	}
}
