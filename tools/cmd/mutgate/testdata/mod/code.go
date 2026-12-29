package mod

// Clamp limits v to [0, limit].
func Clamp(v, limit int) int {
	if v < 0 {
		return 0
	}
	if v > limit {
		return limit
	}
	return v
}

type Counter struct{ n int }

// Step adds one until the limit.
func (c *Counter) Step(limit int) {
	for c.n < limit {
		c.n++
	}
}
