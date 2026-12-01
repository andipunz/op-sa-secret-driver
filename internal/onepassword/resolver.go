// Package onepassword wraps the official 1Password Go SDK, authenticated
// with a Service Account token (no 1Password Connect server involved).
package onepassword

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	op "github.com/1password/onepassword-sdk-go"
)

const integrationName = "Docker Swarm Secret Driver"

// Defaults for the resolver's protections against burning the service
// account's request quota.
const (
	// DefaultClientInterval is the minimum time between two attempts to
	// create an SDK client. A client younger than this isn't replaced on
	// failure, and a failed authentication is reported again without a new
	// attempt until it has passed.
	DefaultClientInterval = 15 * time.Second
	// DefaultBreakerMin and DefaultBreakerMax bound how long all requests
	// to 1Password are paused after a rate-limit error. The pause doubles
	// with every rate-limit error that follows one, and resets after a
	// request succeeds.
	DefaultBreakerMin = time.Minute
	DefaultBreakerMax = 15 * time.Minute
)

// sdkClient is the subset of the SDK this package needs. Narrowing it to an
// interface lets tests substitute a fake client without going through the
// real SDK, which loads a WebAssembly runtime and requires a valid token;
// sdkAdapter implements it on top of an *op.Client.
type sdkClient interface {
	Resolve(ctx context.Context, secretReference string) (string, error)
	ListVaults(ctx context.Context) ([]op.VaultOverview, error)
	ListItems(ctx context.Context, vaultID string) ([]op.ItemOverview, error)
}

type sdkAdapter struct{ c *op.Client }

func (a sdkAdapter) Resolve(ctx context.Context, ref string) (string, error) {
	return a.c.Secrets().Resolve(ctx, ref)
}

func (a sdkAdapter) ListVaults(ctx context.Context) ([]op.VaultOverview, error) {
	return a.c.Vaults().List(ctx)
}

func (a sdkAdapter) ListItems(ctx context.Context, vaultID string) ([]op.ItemOverview, error) {
	return a.c.Items().List(ctx, vaultID, op.NewItemListFilterTypeVariantByState(&op.ItemListFilterByStateInner{Active: true}))
}

// Resolver resolves op:// references through a lazily created SDK client.
type Resolver struct {
	// tokenFunc returns the current service account token. It is called
	// again each time the client is (re)created, so a token backed by a
	// file (OP_SERVICE_ACCOUNT_TOKEN_FILE) picks up rotation without a
	// process restart.
	tokenFunc func() (string, error)
	version   string
	log       *slog.Logger

	// newClient and validate default to the real SDK (see NewResolver);
	// tests override them to avoid depending on it.
	newClient func(ctx context.Context, token, version string) (sdkClient, error)
	validate  func(ctx context.Context, ref string) error
	now       func() time.Time

	clientInterval         time.Duration
	breakerMin, breakerMax time.Duration

	mu            sync.Mutex
	client        sdkClient
	lastAttempt   time.Time // last attempt to create a client
	lastAttemptOK bool
	lastAuthErr   error

	bmu            sync.Mutex
	breakerUntil   time.Time
	breakerBackoff time.Duration // 0 while closed

	stats stats
}

// NewResolver creates a resolver. The SDK client is created on first use, so
// the plugin starts (and can be configured) even before a token is set.
func NewResolver(tokenFunc func() (string, error), version string, log *slog.Logger) *Resolver {
	return &Resolver{
		tokenFunc:      tokenFunc,
		version:        version,
		log:            log,
		newClient:      newSDKClient,
		validate:       op.Secrets.ValidateSecretReference,
		now:            time.Now,
		clientInterval: DefaultClientInterval,
		breakerMin:     DefaultBreakerMin,
		breakerMax:     DefaultBreakerMax,
		stats:          newStats(),
	}
}

func newSDKClient(ctx context.Context, token, version string) (sdkClient, error) {
	c, err := op.NewClient(ctx,
		op.WithServiceAccountToken(token),
		op.WithIntegrationInfo(integrationName, version),
	)
	if err != nil {
		return nil, err
	}
	return sdkAdapter{c}, nil
}

// ErrNoToken is returned when no service account token is configured.
var ErrNoToken = errors.New("no service account token configured: run `docker plugin set <plugin> OP_SERVICE_ACCOUNT_TOKEN=ops_...`")

// getClient returns the current client, creating one if there is none. The
// mutex makes creation single-flight: concurrent callers wait for the one
// attempt in progress instead of authenticating in parallel.
func (r *Resolver) getClient(ctx context.Context) (sdkClient, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.client != nil {
		return r.client, nil
	}
	if !r.lastAttemptOK && r.lastAuthErr != nil && r.now().Sub(r.lastAttempt) < r.clientInterval {
		return nil, r.lastAuthErr
	}
	token, err := r.tokenFunc()
	if err != nil {
		return nil, fmt.Errorf("reading service account token: %w", err)
	}
	if token == "" {
		return nil, ErrNoToken
	}
	if err := r.breakerErr(); err != nil {
		return nil, err
	}
	r.lastAttempt = r.now()
	r.stats.request("auth")
	c, err := r.newClient(ctx, token, r.version)
	if err != nil {
		class := classify(err)
		r.stats.failure("auth", class)
		if class == classRateLimited {
			r.tripBreaker()
		}
		err = wrap(fmt.Errorf("authenticating service account: %w", err), class)
		if ctx.Err() != nil {
			// The caller gave up; that says nothing about the next login.
			r.lastAttempt = time.Time{}
			return nil, err
		}
		r.lastAttemptOK, r.lastAuthErr = false, err
		return nil, err
	}
	r.log.Info("1Password service account client ready")
	r.client, r.lastAttemptOK, r.lastAuthErr = c, true, nil
	return c, nil
}

// reset drops bad so the next getClient creates a new client. It reports
// whether a retry can use a different client than bad: not if bad was
// created less than clientInterval ago, since replacing a session that new
// is what floods 1Password with logins (and fails with "invalid client id").
func (r *Resolver) reset(bad sdkClient) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.client != bad {
		return true // someone else already replaced it
	}
	if r.now().Sub(r.lastAttempt) < r.clientInterval {
		return false
	}
	r.client = nil
	return true
}

// Warmup authenticates early so the first real secret request is fast
// (creating the client loads and compiles the SDK's WebAssembly core).
func (r *Resolver) Warmup(ctx context.Context) error {
	_, err := r.getClient(ctx)
	return err
}

// Resolve returns the value behind a secret reference.
func (r *Resolver) Resolve(ctx context.Context, ref string) (string, error) {
	if err := r.validate(ctx, ref); err != nil {
		return "", &permanentError{fmt.Errorf("invalid secret reference %q: %w", ref, err)}
	}
	var v string
	err := r.do(ctx, "resolve", func(c sdkClient) (err error) {
		v, err = c.Resolve(ctx, ref)
		return err
	})
	return v, err
}

// do runs one request against 1Password: not at all while the rate-limit
// breaker is open, and a second time with a fresh client if the first
// failure might be an expired session or a rotated token.
func (r *Resolver) do(ctx context.Context, op string, fn func(sdkClient) error) error {
	if err := r.breakerErr(); err != nil {
		return err
	}
	c, err := r.getClient(ctx)
	if err != nil {
		return err
	}
	err = r.attempt(op, c, fn)
	if err == nil || ctx.Err() != nil || classify(err) != classOther {
		return err
	}
	if !r.reset(c) {
		return err
	}
	r.log.Warn("1Password request failed, retrying with a fresh client", "op", op, "err", err)
	c2, err2 := r.getClient(ctx)
	if err2 != nil {
		return fmt.Errorf("%w (reconnect failed: %v)", err, err2)
	}
	return r.attempt(op, c2, fn)
}

func (r *Resolver) attempt(op string, c sdkClient, fn func(sdkClient) error) error {
	r.stats.request(op)
	err := fn(c)
	if err == nil {
		r.breakerSuccess()
		return nil
	}
	class := classify(err)
	r.stats.failure(op, class)
	if class == classRateLimited {
		r.tripBreaker()
	}
	return wrap(err, class)
}

// --- rate-limit circuit breaker ---------------------------------------------
//
// One reference that keeps failing used to be able to spend the whole quota
// of the service account, after which every other reference failed too. Once
// 1Password reports a rate limit, no request is sent for a while, so the
// quota can recover and isn't spent on calls that would fail anyway.

func (r *Resolver) breakerErr() error {
	r.bmu.Lock()
	defer r.bmu.Unlock()
	if wait := r.breakerUntil.Sub(r.now()); wait > 0 {
		r.stats.breakerRejected()
		return fmt.Errorf("%w: requests to 1Password paused for another %s", ErrRateLimited, wait.Round(time.Second))
	}
	return nil
}

func (r *Resolver) tripBreaker() {
	r.bmu.Lock()
	defer r.bmu.Unlock()
	now := r.now()
	if now.Before(r.breakerUntil) {
		return // already open: a request that started before it opened
	}
	if r.breakerBackoff == 0 {
		r.breakerBackoff = r.breakerMin
	} else {
		r.breakerBackoff = min(2*r.breakerBackoff, r.breakerMax)
	}
	r.breakerUntil = now.Add(r.breakerBackoff)
	r.stats.breakerOpened()
	r.log.Error("1Password rate limit exceeded, pausing all requests to 1Password",
		"for", r.breakerBackoff.String(), "until", r.breakerUntil.UTC().Format(time.RFC3339))
}

func (r *Resolver) breakerSuccess() {
	r.bmu.Lock()
	defer r.bmu.Unlock()
	if r.breakerBackoff != 0 {
		r.breakerBackoff = 0
		r.log.Info("1Password requests succeed again, rate-limit pause over")
	}
}

// breakerOpen reports whether requests are currently paused.
func (r *Resolver) breakerOpen() bool {
	r.bmu.Lock()
	defer r.bmu.Unlock()
	return r.now().Before(r.breakerUntil)
}
