// Forwarding failure classification.

package forward

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"

	"github.com/Alex-Zechariah-02/apiward/internal/compile"
)

// ForwardFailure maps a forwarding failure to the gateway's answer: 504 when
// the upstream timed out, 503 when no upstream could be used, and 502
// otherwise.
func ForwardFailure(err error) (int, compile.Code) {
	switch {
	case errors.Is(err, ErrUpstreamTimeout):
		return http.StatusGatewayTimeout, compile.CodeTimeout
	case errors.Is(err, ErrNoUpstream):
		return http.StatusServiceUnavailable, compile.CodeUnavailable
	case errors.Is(err, errEjected):
		return http.StatusServiceUnavailable, compile.CodeUnreachable
	}
	return http.StatusBadGateway, compile.CodeUnreachable
}

// Delivery states what is known about whether an exchange reached an upstream
// connection before it failed without a response.
type Delivery uint8

const (
	// DeliveryNone means no upstream connection existed.
	DeliveryNone Delivery = iota
	// DeliveryUnknown means the exchange had an upstream connection and the
	// upstream may have acted on the request.
	DeliveryUnknown
	// DeliveryCancelled means the client went away after the exchange had an
	// upstream connection.
	DeliveryCancelled
)

// ExchangeFailure classifies an exchange that failed before any response by
// what is known about delivery and, for the gateway's answer, whether the
// upstream timed out.
func ExchangeFailure(err error, delivery Delivery) error {
	switch delivery {
	case DeliveryNone:
		return fmt.Errorf("%w: %w", errNotSent, err)
	case DeliveryCancelled:
		return fmt.Errorf("%w: %w", errClientGone, err)
	case DeliveryUnknown:
	}
	// Once connected, only the response-header timeout and a deadline that
	// the host set on the request end the exchange with a timeout error.
	if netErr, ok := errors.AsType[net.Error](err); ok && netErr.Timeout() {
		return fmt.Errorf("%w: %w: %w", ErrUpstreamTimeout, errMaybeSent, err)
	}
	return fmt.Errorf("%w: %w", errMaybeSent, err)
}

func (p *upstreamProxy) connectFailure(ctx context.Context, b *binding, err error) error {
	p.ejector.settle(endpointOf(b.destination.Endpoint()), b.probe, clientLeft(ctx, err), p.clock.Now())
	return ExchangeFailure(err, DeliveryNone)
}

func sentFailure(ctx context.Context, err error) error {
	delivery := DeliveryUnknown
	if clientLeft(ctx, err) {
		delivery = DeliveryCancelled
	}
	return ExchangeFailure(err, delivery)
}

// clientLeft reports whether err is the request's context being cancelled,
// read when the exchange failed: a later cancel cannot turn an upstream
// failure into one. A context past its deadline is a limit the host set on
// the request, so the upstream was too slow and the client did not leave.
func clientLeft(ctx context.Context, err error) bool {
	return ctx.Err() != nil && errors.Is(err, context.Canceled)
}

// FailureReason states what is known about the delivery of a request whose
// forwarding failed before any response: "not_sent" when it never reached
// the upstream, or why not when the gateway refused the connection
// ("destination_refused": an address no setting allows; "certificate_invalid";
// "tls_handshake_failed"; "upstream_ejected": the endpoint failed to connect
// repeatedly and is ejected for a while), "outcome_unknown" when the upstream may have acted
// on it, and
// "client_cancelled" when the client went away after it was handed to an
// upstream connection, which leaves the outcome unknown too. A forwarder that
// cannot tell gives no reason.
func FailureReason(err error) string {
	switch {
	case errors.Is(err, errEjected):
		return "upstream_ejected"
	case errors.Is(err, errRefused):
		return "destination_refused"
	case errors.Is(err, errCertificate):
		return "certificate_invalid"
	case errors.Is(err, errHandshake), errors.Is(err, errProfileMissing):
		return "tls_handshake_failed"
	case errors.Is(err, errNotSent):
		return "not_sent"
	case errors.Is(err, errClientGone):
		return "client_cancelled"
	case errors.Is(err, errMaybeSent):
		return "outcome_unknown"
	}
	return ""
}
