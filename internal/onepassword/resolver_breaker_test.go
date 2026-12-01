package onepassword

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	op "github.com/1password/onepassword-sdk-go"
)

// The exact error strings seen from SDK v0.4.1 in the incident of issue #15.
const (
	errNotFound  = "error resolving secret reference: no item matched the secret reference query"
	errRateLimit = "error resolving secret reference: performing a vault operation: rate limit exceeded"
)

func TestClassify(t *testing.T) {
	tests := []struct {
		err  error
		want errClass
	}{
		{errors.New(errNotFound), classPermanent},
		{errors.New("error resolving secret reference: no vault matched the secret reference query"), classPermanent},
		{errors.New("error resolving secret reference: no field matched the secret reference query"), classPermanent},
		{errors.New("Permission denied"), classPermanent},
		{errors.New(errRateLimit), classRateLimited},
		{errors.New("http error: 429 Too Many Requests"), classRateLimited},
		{errors.New("status 429"), classRateLimited},
		{&op.RateLimitExceededError{}, classRateLimited},
		{wrap(errors.New("x"), classRateLimited), classRateLimited},
		{errors.New("invalid client id"), classOther},
		{errors.New("session expired"), classOther},
		{errors.New("item a4290b not loaded"), classOther},
	}
	for _, tt := range tests {
		if got := classify(tt.err); got != tt.want {
			t.Errorf("classify(%q) = %v, want %v", tt.err, got, tt.want)
		}
	}
}

// fakeClock is a settable clock for the resolver's breaker and throttle.
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

func withClock(r *Resolver) *fakeClock {
	c := &fakeClock{t: time.Unix(1_000_000, 0)}
	r.now = c.now
	return c
}

func TestResolvePermanentErrorIsNotRetried(t *testing.T) {
	c := &fakeClient{results: []fakeResult{{err: errors.New(errNotFound)}}}
	r, newClientCalls := newTestResolver("ops_token", c)

	_, err := r.Resolve(context.Background(), "op://V/missing/password")
	var p interface{ Permanent() bool }
	if !errors.As(err, &p) || !p.Permanent() {
		t.Fatalf("expected a permanent error, got %v", err)
	}
	if len(c.calls) != 1 || len(*newClientCalls) != 1 {
		t.Fatalf("expected one lookup and one client, got %d lookups and %d clients", len(c.calls), len(*newClientCalls))
	}
}

func TestResolveInvalidReferenceIsPermanent(t *testing.T) {
	r, _ := newTestResolver("ops_token")
	r.validate = func(context.Context, string) error { return errors.New("bad syntax") }
	_, err := r.Resolve(context.Background(), "op://x")
	var p interface{ Permanent() bool }
	if !errors.As(err, &p) {
		t.Fatalf("expected a permanent error, got %v", err)
	}
}

func TestRateLimitOpensBreaker(t *testing.T) {
	c := &fakeClient{results: []fakeResult{
		{err: errors.New(errRateLimit)},
		{err: errors.New(errRateLimit)},
		{value: "s3cr3t"},
	}}
	r, newClientCalls := newTestResolver("ops_token", c)
	clock := withClock(r)
	ctx := context.Background()

	_, err := r.Resolve(ctx, "op://V/a/password")
	if !errors.Is(err, ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited, got %v", err)
	}
	if len(c.calls) != 1 || len(*newClientCalls) != 1 {
		t.Fatalf("a rate limit must not be retried: %d lookups, %d clients", len(c.calls), len(*newClientCalls))
	}

	// While open, no reference (not even a different one) reaches 1Password,
	// and neither does version polling.
	if _, err := r.Resolve(ctx, "op://V/other/password"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("expected the open breaker to fail fast, got %v", err)
	}
	if _, errs := r.Versions(ctx, []string{"op://V/a/password"}); !errors.Is(errs["op://V/a/password"], ErrRateLimited) {
		t.Fatalf("expected Versions to fail fast, got %v", errs)
	}
	if len(c.calls) != 1 || len(c.listCalls) != 0 {
		t.Fatalf("expected no requests while the breaker is open, got %v %v", c.calls, c.listCalls)
	}

	// After the first pause, another rate limit doubles it.
	clock.advance(DefaultBreakerMin)
	if _, err := r.Resolve(ctx, "op://V/a/password"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("expected a second rate limit, got %v", err)
	}
	clock.advance(DefaultBreakerMin)
	if _, err := r.Resolve(ctx, "op://V/a/password"); !errors.Is(err, ErrRateLimited) || len(c.calls) != 2 {
		t.Fatalf("expected the breaker to stay open for 2m, got %v after %d lookups", err, len(c.calls))
	}
	clock.advance(DefaultBreakerMin)
	if v, err := r.Resolve(ctx, "op://V/a/password"); err != nil || v != "s3cr3t" {
		t.Fatalf("expected the breaker to close, got %q, %v", v, err)
	}
	if r.breakerBackoff != 0 {
		t.Fatalf("expected a success to reset the backoff, got %s", r.breakerBackoff)
	}

	var out strings.Builder
	r.WriteMetrics(&out)
	for _, want := range []string{
		`opsa_onepassword_requests_total{op="resolve"} 3`,
		`opsa_onepassword_errors_total{op="resolve",class="rate_limited"} 2`,
		"opsa_breaker_open 0",
		"opsa_breaker_opened_total 2",
		"opsa_breaker_rejected_total 3",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("metrics lack %q:\n%s", want, out.String())
		}
	}
}

func TestBreakerBackoffIsCapped(t *testing.T) {
	r, _ := newTestResolver("ops_token")
	clock := withClock(r)
	for range 10 {
		r.tripBreaker()
		clock.advance(r.breakerBackoff)
	}
	if r.breakerBackoff != DefaultBreakerMax {
		t.Fatalf("expected the pause to be capped at %s, got %s", DefaultBreakerMax, r.breakerBackoff)
	}
}

func TestRateLimitedAuthOpensBreaker(t *testing.T) {
	r, _ := newTestResolver("ops_token")
	withClock(r)
	calls := 0
	r.newClient = func(context.Context, string, string) (sdkClient, error) {
		calls++
		return nil, errors.New("Too Many Requests")
	}
	for range 3 {
		if _, err := r.Resolve(context.Background(), "op://V/a/password"); !errors.Is(err, ErrRateLimited) {
			t.Fatalf("expected ErrRateLimited, got %v", err)
		}
	}
	if calls != 1 {
		t.Fatalf("expected one login attempt, got %d", calls)
	}
}

func TestYoungClientIsNotReplaced(t *testing.T) {
	c := &fakeClient{results: []fakeResult{{err: errors.New("invalid client id")}, {err: errors.New("invalid client id")}, {value: "ok"}}}
	fresh := &fakeClient{results: []fakeResult{{value: "s3cr3t"}}}
	r, newClientCalls := newTestResolver("ops_token", c, fresh)
	r.clientInterval = DefaultClientInterval
	clock := withClock(r)
	ctx := context.Background()

	if _, err := r.Resolve(ctx, "op://V/a/password"); err == nil {
		t.Fatal("expected an error")
	}
	if len(*newClientCalls) != 1 {
		t.Fatalf("a client younger than %s must not be replaced, got %d clients", DefaultClientInterval, len(*newClientCalls))
	}

	clock.advance(DefaultClientInterval)
	if v, err := r.Resolve(ctx, "op://V/a/password"); err != nil || v != "s3cr3t" {
		t.Fatalf("expected a retry with a fresh client, got %q, %v", v, err)
	}
	if len(*newClientCalls) != 2 {
		t.Fatalf("expected a second client, got %d", len(*newClientCalls))
	}
}

func TestFailedLoginIsThrottled(t *testing.T) {
	r, _ := newTestResolver("ops_token")
	r.clientInterval = DefaultClientInterval
	clock := withClock(r)
	calls := 0
	r.newClient = func(context.Context, string, string) (sdkClient, error) {
		calls++
		return nil, errors.New("invalid service account token")
	}
	for range 3 {
		if _, err := r.Resolve(context.Background(), "op://V/a/password"); err == nil {
			t.Fatal("expected an error")
		}
	}
	if calls != 1 {
		t.Fatalf("expected one login attempt within the interval, got %d", calls)
	}
	clock.advance(DefaultClientInterval)
	_, _ = r.Resolve(context.Background(), "op://V/a/password")
	if calls != 2 {
		t.Fatalf("expected a new login attempt after the interval, got %d", calls)
	}
}

func TestVersionsStopAtRateLimit(t *testing.T) {
	c := &fakeClient{vaults: []op.VaultOverview{{ID: "v1", Title: "A"}, {ID: "v2", Title: "B"}}}
	r, _ := newTestResolver("ops_token", c)
	withClock(r)
	r.tripBreaker()

	_, errs := r.Versions(context.Background(), []string{"op://A/x/password", "op://B/y/password"})
	if len(errs) != 2 || !slices.Equal(c.listCalls, nil) {
		t.Fatalf("expected both to fail without requests, got %v, %v", errs, c.listCalls)
	}
}

func TestCanceledLoginIsNotThrottled(t *testing.T) {
	r, _ := newTestResolver("ops_token")
	r.clientInterval = DefaultClientInterval
	withClock(r)
	calls := 0
	r.newClient = func(ctx context.Context, _, _ string) (sdkClient, error) {
		calls++
		if calls == 1 {
			return nil, context.DeadlineExceeded
		}
		return &fakeClient{results: []fakeResult{{value: "s3cr3t"}}}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := r.Resolve(ctx, "op://V/a/password"); err == nil {
		t.Fatal("expected an error")
	}
	if v, err := r.Resolve(context.Background(), "op://V/a/password"); err != nil || v != "s3cr3t" {
		t.Fatalf("a canceled login must not block the next one, got %q, %v", v, err)
	}
}
