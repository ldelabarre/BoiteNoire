package server

import "strings"

// Agents and servers older than the English version stored some texts in
// French. The database is left as it is: they are translated when read, which
// also covers old agents that are still running.

var legacyText = map[string]string{
	// Conn.Err
	"abandonnée":    "aborted",
	"refusée":       "refused",
	"délai dépassé": "timed out",
	"injoignable":   "unreachable",
	// Host.Missing
	"programme des connexions entrantes": "program of inbound connections",
	"échanges UDP émis":                  "UDP traffic sent",
	"échanges UDP reçus":                 "UDP traffic received",
	"échanges UDP IPv6 émis":             "UDP IPv6 traffic sent",
	"processus tués faute de mémoire":    "processes killed for lack of memory",
	"connexions ouvertes avant l'agent":  "connections opened before the agent",
	"fichiers ouverts":                   "files opened",
	"fichiers supprimés":                 "files deleted",
	"fichiers renommés":                  "files renamed",
	"liens physiques créés":              "hard links created",
	"liens symboliques créés":            "symbolic links created",
	// SigmaRule.Made
	"modèle local": "local model",
}

func english(s string) string {
	if t, ok := legacyText[s]; ok {
		return t
	}
	return s
}

const (
	legacyContainer = "conteneur "
	container       = "container "
	// unitText is the unit column, as englishUnit would display it.
	unitText = `replace(unit,'` + legacyContainer + `','` + container + `')`
)

func englishUnit(s string) string {
	if id, ok := strings.CutPrefix(s, legacyContainer); ok {
		return container + id
	}
	return s
}
