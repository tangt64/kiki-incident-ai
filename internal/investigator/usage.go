package investigator

import "context"

type usageKey struct{}
type usageCount struct {
	Total int `json:"total_tokens"`
}

func WithUsage(ctx context.Context, f func(int)) context.Context {
	return context.WithValue(ctx, usageKey{}, f)
}
func (v usageCount) record(ctx context.Context) {
	if f, ok := ctx.Value(usageKey{}).(func(int)); ok && v.Total > 0 {
		f(v.Total)
	}
}
