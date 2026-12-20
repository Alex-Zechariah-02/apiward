// The content type of each Dashboard asset extension, fixed rather than
// guessed from the host's registry.

package adminui

// Type gives the content type of a served asset's extension: the gateway
// serves only these extensions, each with a fixed content type, and any
// other extension is not served.
func Type(ext string) string {
	switch ext {
	case ".js":
		return "text/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".woff2":
		return "font/woff2"
	}
	return ""
}
