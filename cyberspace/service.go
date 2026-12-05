package cyberspace

import (
	"context"
	"sync"
	"time"
)

// Runner executes searches across independent providers. Configs are supplied
// by the server layer on each call so credential changes take effect without
// rebuilding the agent or scheduler.
type Runner struct {
	Timeout time.Duration
}

type ProviderSelection struct {
	Name   string `json:"name"`
	Config Config `json:"-"`
}

type SearchAllResponse struct {
	Query     string   `json:"query"`
	Page      int      `json:"page"`
	PageSize  int      `json:"page_size"`
	Results   []Result `json:"results"`
	Providers []Status `json:"providers"`
	TookMS    int64    `json:"took_ms"`
}

func (r *Runner) SearchAll(ctx context.Context, req SearchRequest, selections []ProviderSelection) SearchAllResponse {
	req = req.Normalized()
	started := time.Now()
	out := SearchAllResponse{Query: req.Query, Page: req.Page, PageSize: req.PageSize}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, sel := range selections {
		name := sel.Name
		cfg := sel.Config
		wg.Add(1)
		go func() {
			defer wg.Done()
			st := Status{Provider: name}
			begin := time.Now()
			client, err := New(name, cfg)
			if err == nil {
				resp, callErr := client.Search(ctx, req)
				st.LatencyMS = time.Since(begin).Milliseconds()
				if callErr != nil {
					applyProviderError(&st, name, callErr)
				} else {
					st.OK = true
					st.Total = resp.Total
					st.HasMore = resp.HasMore
					st.Count = len(resp.Results)
					st.Quota = resp.Quota
					mu.Lock()
					out.Results = append(out.Results, resp.Results...)
					mu.Unlock()
				}
			} else {
				st.LatencyMS = time.Since(begin).Milliseconds()
				applyProviderError(&st, name, err)
			}
			mu.Lock()
			out.Providers = append(out.Providers, st)
			mu.Unlock()
		}()
	}
	wg.Wait()
	// Stable provider order despite concurrent completion.
	order := map[string]int{}
	for i, p := range Providers {
		order[p] = i
	}
	for i := 0; i < len(out.Providers); i++ {
		for j := i + 1; j < len(out.Providers); j++ {
			if order[out.Providers[j].Provider] < order[out.Providers[i].Provider] {
				out.Providers[i], out.Providers[j] = out.Providers[j], out.Providers[i]
			}
		}
	}
	out.TookMS = time.Since(started).Milliseconds()
	return out
}

func applyProviderError(st *Status, name string, err error) {
	pe, ok := err.(*ProviderError)
	if !ok {
		st.ErrorKind = "network"
		st.Error = safeNetworkError(err)
		return
	}
	st.ErrorKind = pe.Kind
	st.Error = pe.Message
	if st.Provider == "" {
		st.Provider = name
	}
}

// TestProvider performs a low-cost query and never includes the key in errors.
func TestProvider(ctx context.Context, name string, cfg Config) (string, int64, error) {
	begin := time.Now()
	client, err := New(name, cfg)
	if err != nil {
		return "", 0, err
	}
	msg, err := client.Test(ctx)
	return msg, time.Since(begin).Milliseconds(), err
}
