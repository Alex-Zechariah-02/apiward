// Ingress checks: requests no policy can act on, client addresses on the
// blocked address list, and the key an address-based rate counter uses for
// each address.

package pipeline

import (
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// admitAddress refuses a request whose client address an active entry of
// the blocked address list covers (403 address_blocked at INGRESS). An
// address that does not parse is refused while any entry exists, since it
// cannot be shown not to match. The list is unset only when the store could
// not be opened; no policy is then published, so CAPTURE refuses the request.
func (h *Handler) admitAddress(q *request) bool {
	list := h.authority.AddressIndex()
	if list == nil || list.Len() == 0 {
		return true
	}
	// The address parsed once at the start; the zero value did not parse.
	if !q.addr.IsValid() {
		q.event.Reason = reasonPeer
		q.reject(audit.StageIngress, http.StatusBadRequest, compile.CodeBadRequest)
		return false
	}
	if list.Blocks(q.addr, h.authority.Clock().Now()) {
		q.event.Reason = compile.CodeAddressBlocked.String()
		q.reject(audit.StageIngress, http.StatusForbidden, compile.CodeAddressBlocked)
		return false
	}
	return true
}

// ingressRefusal names why a request no policy can act on is refused, or
// returns "": only origin-form targets, no tunnelling, bounded declared size.
// A protocol upgrade would turn an admitted request into a raw stream the
// policy never sees. The proxy removes every header named in Connection, so
// naming a gateway header there would strip it after it is set. HTTP/2 reads
// an unparsable Content-Length as 0 and keeps the stream open, where HTTP/1
// refuses the request; both are refused. HTTP/2 also carries a space in the
// query, which would end the target in the request line to the upstream; the
// check of the path finds one there.
func (h *Handler) ingressRefusal(r *http.Request) string {
	switch {
	case r.Method == http.MethodConnect:
		return "connect"
	case !strings.HasPrefix(r.RequestURI, "/") && !absoluteForm(r), strings.Contains(r.URL.RawQuery, " "):
		return "target"
	case r.Header.Get("Upgrade") != "":
		return "upgrade"
	case slices.ContainsFunc(policy.ConnectionNames(r.Header), compile.IsGatewayHeader):
		return "connection_header"
	case slices.ContainsFunc(r.Header.Values("Content-Length"), func(v string) bool { return v != strconv.FormatInt(r.ContentLength, 10) }):
		return "content_length"
	case r.ProtoMajor > 1 && spaced(r.Header):
		return "header_space"
	case r.ContentLength > h.maxBodyBytes:
		return reasonTooLarge
	}
	return ""
}

// spaced reports whether a field value begins or ends with white space, which
// HTTP/2 forbids (RFC 9113 section 8.2.1) and net/http lets through. The
// HTTP/1 request to the upstream drops the space, so the policy and the
// upstream would read two values.
func spaced(header http.Header) bool {
	for _, values := range header {
		for _, value := range values {
			if value != strings.Trim(value, " \t") {
				return true
			}
		}
	}
	return false
}

// absoluteForm accepts an absolute-form target (RFC 9112 section 3.2.2),
// such as "http://shop.test/orders": net/http then takes the host from the
// target and ignores Host, as the RFC requires. Credentials in the target
// (RFC 9110 section 4.2.4) and other schemes are refused.
func absoluteForm(r *http.Request) bool {
	u := r.URL
	return (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && u.User == nil && u.Opaque == ""
}

// rateAddress is the rate key of a client address: an IPv4 address itself,
// an IPv6 address masked to the configured prefix. text is addr's text
// form, already built for the record. Blocked-address checks and the
// security log keep the exact address.
func (h *Handler) rateAddress(addr netip.Addr, text string) string {
	if !addr.Is6() {
		return text
	}
	// h.ipv6Prefix stays a valid IPv6 prefix length, bounded to 48 to 128.
	prefix := netip.PrefixFrom(addr, h.ipv6Prefix).Masked()
	return prefix.String()
}
