// Schema refusal checks: a statement the database refuses with one SQLite
// extended result code, from the constraint or trigger the message names.

package gatewaytest

import (
	"errors"
	"strings"

	"modernc.org/sqlite"
)

// Refused reports that err is a SQLite refusal with the extended result code
// code whose message names discriminator: the constraint or trigger that
// refused. The code proves the kind of refusal, and the name tells apart two
// constraints of that kind.
func Refused(err error, code int, discriminator string) bool {
	sqliteErr, ok := errors.AsType[*sqlite.Error](err)
	return ok && sqliteErr.Code() == code && strings.Contains(sqliteErr.Error(), discriminator)
}
