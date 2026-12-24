// A keys reload: the configuration file read again with the checks of a
// start; the reloadable settings are applied, and the settings that changed
// but take effect only at a restart are returned as warnings.

package gateway

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/operator"
)

// reloadableSettings lists the settings a keys reload applies; every other
// setting takes effect only at a restart. The listener certificate is read
// again from the files named at start.
func reloadableSettings() [6]string {
	return [6]string{"gateway.jwt", "upstream.allow_public_addresses", "upstream.tls_profiles", "upstream.tls_session_lifetime", "upstream.identity_key", "upstream.retiring_identity_key"}
}

// reloadKeys reads the configuration file again, with the checks of a start,
// and returns its trust, upstream network and identity key settings with the
// gateway.reloaded record of the file. Every other setting the file now
// holds differently is named in the warnings: a reload does not apply it, and
// refusing the whole reload for it would keep a compromised key in force.
func (cfg nativeConfig) reloadKeys() (controller.Reload, error) {
	reloaded, err := readNativeConfig(cfg.source.path)
	if err == nil {
		err = reloaded.loadNetwork()
	}
	if err == nil && !cfg.unsigned {
		err = reloaded.identity(reloaded.file.Upstream, cfg.controller.Database)
		if err == nil {
			err = reloaded.requireIdentity()
		}
	}
	if err == nil {
		err = operator.CheckPaths(reloaded.source.path, operatorConfig(reloaded), "run", nil)
	}
	if err != nil {
		return controller.Reload{}, err
	}
	changed, err := restartOnly(cfg.file, reloaded.file)
	if err != nil {
		return controller.Reload{}, err
	}
	var warnings []string
	if len(changed) > 0 {
		warnings = []string{"changed settings take effect only at a restart: " + strings.Join(changed, ", ")}
	}
	read := controller.Reload{Trust: reloaded.controller.JWT, Network: reloaded.controller.Network, Warnings: warnings,
		Record: audit.Event{Kind: reloadedKind, File: reloaded.source.path, Digest: reloaded.source.digest, ResolvedDigest: resolvedDigest(reloaded.file)}}
	if !cfg.unsigned {
		read.Signer = reloaded.signer
	}
	return read, nil
}

// restartOnly names the settings other than the reloadable ones that differ
// between two configurations, sorted.
func restartOnly(running, reloaded nativeFile) ([]string, error) {
	before, err := settingValues(running)
	if err != nil {
		return nil, err
	}
	after, err := settingValues(reloaded)
	if err != nil {
		return nil, err
	}
	var changed []string
	settings := reloadableSettings()
	for name, value := range after {
		if !slices.Contains(settings[:], name) && before[name] != value {
			changed = append(changed, name)
		}
	}
	slices.Sort(changed)
	return changed, nil
}

// settingValues is each setting of f by its name ("data.listen") as JSON
// text; the version is a setting of its own.
func settingValues(f nativeFile) (map[string]string, error) {
	data, err := json.Marshal(f)
	if err != nil {
		return nil, err
	}
	var sections map[string]json.RawMessage
	if err := json.Unmarshal(data, &sections); err != nil {
		return nil, err
	}
	values := map[string]string{}
	for section, raw := range sections {
		var members map[string]json.RawMessage
		if json.Unmarshal(raw, &members) != nil {
			values[section] = string(raw)
			continue
		}
		for name, value := range members {
			values[section+"."+name] = string(value)
		}
	}
	return values, nil
}

// reloadedKind is the audit kind of an applied reload.
const reloadedKind = "gateway.reloaded"
