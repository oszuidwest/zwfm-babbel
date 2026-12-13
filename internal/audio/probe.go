package audio

import (
	"context"
	"sync"
)

// probeConcurrency bounds how many ffprobe processes one bulletin runs at once.
// The probes run under the station's generation lock, so they should finish
// quickly without flooding a small server with processes.
const probeConcurrency = 4

// probeDurations measures every path with at most limit probes running at
// once and returns the lengths in the order of paths. On failure it returns
// the index of the first failing path in that order, so which error is
// reported does not depend on scheduling.
func probeDurations(
	ctx context.Context,
	paths []string,
	limit int,
	probe func(context.Context, string) (float64, error),
) ([]float64, int, error) {
	seconds := make([]float64, len(paths))
	errs := make([]error, len(paths))
	slots := make(chan struct{}, max(1, limit))
	var wg sync.WaitGroup
	for i, path := range paths {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			seconds[i], errs[i] = probe(ctx, path)
		})
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			return nil, i, err
		}
	}
	return seconds, -1, nil
}
