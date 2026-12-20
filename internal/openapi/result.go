// Import result checks: the policy an import writes passes what staging runs
// on the written bytes, and a capacity refusal names the limits it met.

package openapi

import (
	"errors"
	"fmt"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/module"
)

// compiles runs the result through what staging runs on the written bytes:
// the size limit, strict decoding, then the compiler, all with resolved limits.
func compiles(result policy.Policy, limits policy.Limits, modules *module.Registry) error {
	document, err := indent(result)
	if err != nil {
		return err
	}
	if len(document) > limits.PolicyBytes {
		err = policy.Invalid(policy.CodeTooLarge, "policy_bytes")
	} else {
		var decoded policy.Policy
		if decoded, err = policy.DecodePolicyWith(document, limits, modules); err == nil {
			err = decoded.CheckReserved()
		}
		if err == nil {
			_, err = compile.CompileWith(decoded, 0, time.Time{}, limits, modules)
		}
	}
	if err != nil {
		return fmt.Errorf("the result is not a valid policy: %w", checkedLimits(err, limits))
	}
	return nil
}

// checkedLimits adds to a capacity refusal the resolved limits the policy
// was checked against; --config checks against a deployment's own.
func checkedLimits(err error, limits policy.Limits) error {
	invalid, ok := errors.AsType[*policy.PolicyError](err)
	if !ok || invalid.Code != policy.CodeLimitExceeded && invalid.Code != policy.CodeTooLarge {
		return err
	}
	return limitsError{err: err, limits: limits}
}
