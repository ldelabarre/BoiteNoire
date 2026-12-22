package agent

import (
	"regexp"
	"strings"
)

const masked = "***"

var (
	secretName = `[\w.-]*(?:passw(?:or)?d|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credentials?)[\w.-]*`
	optSecret  = regexp.MustCompile(`(?i)^--?` + secretName + `$`)
	assign     = regexp.MustCompile(`(?i)(^|[\s;&?"'{,])(-{0,2}` + secretName + `["']?\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s;&"',}]+)`)
	urlPass    = regexp.MustCompile(`(\b[a-zA-Z][\w+.-]*://[^\s:/@]*:)[^\s@/]+@`)
	authHeader = regexp.MustCompile(`(?i)\b((?:proxy-)?authorization:\s*(?:\w+\s+)?|bearer\s+)[^\s"']+`)
	inlineOpt  = regexp.MustCompile(`(?i)(\s--?` + secretName + `\s+)([^\s-][^\s]*)`)
	userPass   = regexp.MustCompile(`^([^:/\s]+):.+$`)
)

// commandLine assemble les arguments comme on les taperait, secrets masqués.
// Le masquage est fait avant l'envoi : le serveur ne reçoit jamais la valeur.
func commandLine(args []string, truncated bool) string {
	prog := ""
	if len(args) > 0 {
		prog = args[0][strings.LastIndexByte(args[0], '/')+1:]
	}
	out := make([]string, len(args))
	for i, a := range args {
		hide := ""
		if i > 0 {
			prev := args[i-1]
			switch {
			case optSecret.MatchString(prev) && !strings.HasPrefix(a, "-"):
				hide = masked
			case prog == "sshpass" && prev == "-p":
				hide = masked
			case prog == "sshpass" && strings.HasPrefix(a, "-p") && len(a) > 2,
				(strings.HasPrefix(prog, "mysql") || strings.HasPrefix(prog, "mariadb")) && strings.HasPrefix(a, "-p") && len(a) > 2:
				hide = "-p" + masked
			case prog == "curl" && (prev == "-u" || prev == "--user" || prev == "-U" || prev == "--proxy-user"):
				hide = userPass.ReplaceAllString(a, "$1:"+masked)
			case prog == "redis-cli" && prev == "-a":
				hide = masked
			}
		}
		if hide == "" {
			hide = maskText(a)
		}
		out[i] = quote(hide)
	}
	s := strings.Join(out, " ")
	if truncated {
		s += " …"
	}
	return strings.ToValidUTF8(s, "\uFFFD")
}

func maskText(s string) string {
	s = urlPass.ReplaceAllString(s, "${1}"+masked+"@")
	s = authHeader.ReplaceAllString(s, "${1}"+masked)
	s = assign.ReplaceAllString(s, "${1}${2}"+masked)
	return inlineOpt.ReplaceAllString(s, "${1}"+masked)
}

func quote(s string) string {
	if s == "" {
		return "''"
	}
	if !strings.ContainsAny(s, " \t\n\"'\\$`;&|<>(){}*?#~!") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
