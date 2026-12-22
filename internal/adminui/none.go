//go:build !embedui

// A build without the Dashboard: development and library builds.

package adminui

import "io/fs"

var Files fs.FS
