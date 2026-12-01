package onepassword

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	op "github.com/1password/onepassword-sdk-go"
)

// ErrRateLimited is wrapped by every error caused by 1Password's rate limit,
// including the ones returned without calling 1Password while the breaker is
// open.
var ErrRateLimited = errors.New("1Password rate limit exceeded")

// errClass is how a failed request should be handled.
type errClass int

const (
	// classOther may be an expired session or a rotated token, so it is
	// worth one retry with a fresh client.
	classOther errClass = iota
	// classPermanent (missing item, no access, bad reference) won't
	// succeed on a new session either.
	classPermanent
	// classRateLimited opens the breaker.
	classRateLimited
)

func (c errClass) String() string {
	switch c {
	case classPermanent:
		return "permanent"
	case classRateLimited:
		return "rate_limited"
	default:
		return "other"
	}
}

// The SDK returns most errors as plain strings, wrapped by whatever operation
// failed (e.g. "error resolving secret reference: performing a vault
// operation: rate limit exceeded"), so the class has to be read from the
// message. Only the top-level RateLimitExceeded error has a type of its own.
var (
	rateLimitMarkers = []string{"rate limit exceeded", "too many requests"}
	permanentMarkers = []string{
		"no item matched", "no vault matched", "no section matched", "no field matched",
		"invalid secret reference", "not a valid secret reference",
		"permission denied", "access denied", "doesn't have permission", "does not have permission",
	}
	status429 = regexp.MustCompile(`\b429\b`)
)

func classify(err error) errClass {
	var rl *op.RateLimitExceededError
	if errors.As(err, &rl) || errors.Is(err, ErrRateLimited) {
		return classRateLimited
	}
	var pe *permanentError
	if errors.As(err, &pe) {
		return classPermanent
	}
	msg := strings.ToLower(err.Error())
	for _, m := range rateLimitMarkers {
		if strings.Contains(msg, m) {
			return classRateLimited
		}
	}
	for _, m := range permanentMarkers {
		if strings.Contains(msg, m) {
			return classPermanent
		}
	}
	if status429.MatchString(msg) {
		return classRateLimited
	}
	return classOther
}

// permanentError marks an error that retrying won't fix. Callers outside this
// package detect it through its Permanent method.
type permanentError struct{ err error }

func (e *permanentError) Error() string   { return e.err.Error() }
func (e *permanentError) Unwrap() error   { return e.err }
func (e *permanentError) Permanent() bool { return true }

// wrap annotates err so errors.Is(err, ErrRateLimited) and the Permanent
// method work on it, keeping its message and chain.
func wrap(err error, class errClass) error {
	switch class {
	case classRateLimited:
		if errors.Is(err, ErrRateLimited) {
			return err
		}
		return fmt.Errorf("%w: %w", ErrRateLimited, err)
	case classPermanent:
		var pe *permanentError
		if errors.As(err, &pe) {
			return err
		}
		return &permanentError{err}
	default:
		return err
	}
}
