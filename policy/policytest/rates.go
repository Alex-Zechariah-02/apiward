// Rate cases: the decisions of one sliding window at its boundary times and
// with a full table, which both limiters take alike.

package policytest

import (
	"strconv"
	"time"
)

// RateStart is the Unix time in milliseconds that the steps count from: the
// first instant of a bucket of every window in Rates.
const RateStart int64 = 1_700_000_000_000

// The decisions of a rate step.
const (
	Admitted   = "admitted"
	Exceeded   = "exceeded"
	NoCapacity = "no_capacity" // a full table refused a new key
)

// Rate is a rate limit case of Count requests per Window. First, Fill other
// keys, FillKey(0) onwards, are each admitted once at RateStart in a limiter
// that holds the default number of counters. Then the steps run in order.
type Rate struct {
	Name   string
	Count  int
	Window time.Duration
	Fill   int
	Steps  []Step
}

// Step is one request of Key at the offset At from RateStart. Wait is the
// Retry-After value in seconds of an exceeded step, and 0 otherwise.
type Step struct {
	At       time.Duration
	Key      string
	Decision string
	Wait     int64
}

// FillKey is the i-th key that fills the table.
func FillKey(i int) string { return "fill-" + strconv.Itoa(i) }

// Rates returns the rate cases. Each expected value follows from the rule:
// with C requests in this bucket, P in the one before and offset d, a
// request is admitted when C + P*(W-d)/W + 1 <= N.
func Rates() []Rate {
	const (
		ms    = time.Millisecond
		sec   = time.Second
		table = 32768 // the default number of counters
	)
	return []Rate{
		{"a full bucket waits for the next one to fade", 2, 10 * sec, 0, []Step{
			{0, "a", Admitted, 0},
			{0, "a", Admitted, 0},
			{0, "a", Exceeded, 15},
			{5 * sec, "a", Exceeded, 10},
			{5*sec + ms, "a", Exceeded, 10},
			{15*sec - ms, "a", Exceeded, 1},
			{15 * sec, "a", Admitted, 0},
			{15 * sec, "a", Exceeded, 5},
		}},
		{"one request per window", 1, sec, 0, []Step{
			{0, "a", Admitted, 0},
			{sec, "a", Exceeded, 1},
			{2*sec - ms, "a", Exceeded, 1},
			{2 * sec, "a", Admitted, 0},
		}},
		{"keys count apart", 1, 10 * sec, 0, []Step{
			{0, "a", Admitted, 0},
			{0, "b", Admitted, 0},
			{0, "a", Exceeded, 20},
		}},
		{"an idle window clears the count", 1, 10 * sec, 0, []Step{
			{0, "a", Admitted, 0},
			{20 * sec, "a", Admitted, 0},
		}},
		{"a refused request is not counted", 1, 10 * sec, 0, []Step{
			{0, "a", Admitted, 0},
			{9 * sec, "a", Exceeded, 11},
			{19 * sec, "a", Exceeded, 1},
			{20 * sec, "a", Admitted, 0},
		}},
		{"an earlier time keeps the bucket", 1, 10 * sec, 0, []Step{
			{10 * sec, "a", Admitted, 0},
			{9 * sec, "a", Exceeded, 21},
		}},
		{"a full table refuses a new key", 1, 10 * sec, table, []Step{
			{0, "a", NoCapacity, 0},
			{0, FillKey(0), Exceeded, 20},
			{20*sec - ms, "a", NoCapacity, 0},
			{20 * sec, "a", Admitted, 0},
		}},
		{"the last free counter", 1, 10 * sec, table - 1, []Step{
			{0, "a", Admitted, 0},
			{0, "b", NoCapacity, 0},
		}},
	}
}
