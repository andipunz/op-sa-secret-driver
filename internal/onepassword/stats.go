package onepassword

import (
	"cmp"
	"fmt"
	"io"
	"maps"
	"slices"
	"sync"
)

// stats counts what the resolver sends to 1Password, so the quota use can be
// watched (and alerted on) before it runs out.
type stats struct {
	mu       sync.Mutex
	requests map[string]uint64    // op -> requests sent
	failures map[[2]string]uint64 // {op, class} -> failed requests
	opened   uint64               // times the breaker opened
	rejected uint64               // requests not sent because the breaker was open
}

func newStats() stats {
	return stats{requests: map[string]uint64{}, failures: map[[2]string]uint64{}}
}

func (s *stats) request(op string) {
	s.mu.Lock()
	s.requests[op]++
	s.mu.Unlock()
}

func (s *stats) failure(op string, class errClass) {
	s.mu.Lock()
	s.failures[[2]string{op, class.String()}]++
	s.mu.Unlock()
}

func (s *stats) breakerOpened() {
	s.mu.Lock()
	s.opened++
	s.mu.Unlock()
}

func (s *stats) breakerRejected() {
	s.mu.Lock()
	s.rejected++
	s.mu.Unlock()
}

// WriteMetrics writes the resolver's counters in the Prometheus text format.
func (r *Resolver) WriteMetrics(w io.Writer) {
	open := 0
	if r.breakerOpen() {
		open = 1
	}
	s := &r.stats
	s.mu.Lock()
	defer s.mu.Unlock()

	fmt.Fprintln(w, "# HELP opsa_onepassword_requests_total Requests sent to 1Password, by operation (auth is a client login).")
	fmt.Fprintln(w, "# TYPE opsa_onepassword_requests_total counter")
	for _, op := range slices.Sorted(maps.Keys(s.requests)) {
		fmt.Fprintf(w, "opsa_onepassword_requests_total{op=%q} %d\n", op, s.requests[op])
	}
	fmt.Fprintln(w, "# HELP opsa_onepassword_errors_total Failed requests to 1Password, by operation and class (permanent, rate_limited, other).")
	fmt.Fprintln(w, "# TYPE opsa_onepassword_errors_total counter")
	keys := slices.SortedFunc(maps.Keys(s.failures), func(a, b [2]string) int {
		return cmp.Or(cmp.Compare(a[0], b[0]), cmp.Compare(a[1], b[1]))
	})
	for _, k := range keys {
		fmt.Fprintf(w, "opsa_onepassword_errors_total{op=%q,class=%q} %d\n", k[0], k[1], s.failures[k])
	}
	fmt.Fprintln(w, "# HELP opsa_breaker_open 1 while requests to 1Password are paused after a rate-limit error.")
	fmt.Fprintln(w, "# TYPE opsa_breaker_open gauge")
	fmt.Fprintf(w, "opsa_breaker_open %d\n", open)
	fmt.Fprintln(w, "# HELP opsa_breaker_opened_total Times requests to 1Password were paused after a rate-limit error.")
	fmt.Fprintln(w, "# TYPE opsa_breaker_opened_total counter")
	fmt.Fprintf(w, "opsa_breaker_opened_total %d\n", s.opened)
	fmt.Fprintln(w, "# HELP opsa_breaker_rejected_total Requests not sent to 1Password because the breaker was open.")
	fmt.Fprintln(w, "# TYPE opsa_breaker_rejected_total counter")
	fmt.Fprintf(w, "opsa_breaker_rejected_total %d\n", s.rejected)
}
