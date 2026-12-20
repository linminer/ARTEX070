package wafir

import (
	"fmt"
	"strconv"
	"strings"
)

// ruleIDBase is the SecRule id the reference renderer emits. Coraza requires a numeric id;
// it is a local evaluation detail, not part of WAFIR identity.
const ruleIDBase = 9000000

// ToSecLang renders a rule's Detection into a ModSecurity SecLang SecRule — the dialect the
// reference engine (Coraza) evaluates. This is one compile target of the portable format;
// a Cloudflare/AWS/Azure adapter renders the same Detection differently. The rendering is
// deterministic: same Detection in, same bytes out.
//
// Scope narrowing is emitted as a ModSecurity rule chain: the scope conditions precede the
// detection condition in one chain, so the rule only fires when every scope condition and
// the detection match. A single chain starter carries the id, phase and disruptive action;
// each link but the last carries `chain`. With no scope, this is a single SecRule.
func ToSecLang(r *Rule) (string, error) {
	d := &r.Detection

	detVar, err := seclangVariable(d.MatchLocation, d.Parameter)
	if err != nil {
		return "", err
	}
	detOp, err := seclangOperator(d.Operator, d.Pattern)
	if err != nil {
		return "", err
	}
	detTransforms, err := seclangTransforms(d.Transformations)
	if err != nil {
		return "", err
	}

	type link struct {
		variable   string
		operator   string
		transforms []string
	}
	var links []link
	if s := d.Scope; s != nil {
		if s.Host != "" {
			links = append(links, link{"REQUEST_HEADERS:Host", "@streq " + s.Host, []string{"none"}})
		}
		if s.Path != "" {
			op := "@streq " + s.Path // exact is the default
			switch s.PathMatch {
			case "regex":
				op = "@rx " + s.Path
			case "prefix":
				op = "@beginsWith " + s.Path
			}
			links = append(links, link{"REQUEST_FILENAME", op, []string{"none"}})
		}
		if s.Method != "" && s.Method != "ANY" {
			links = append(links, link{"REQUEST_METHOD", "@streq " + s.Method, []string{"none"}})
		}
	}
	links = append(links, link{detVar, detOp, detTransforms})

	disruptive, err := seclangAction(d.Action)
	if err != nil {
		return "", err
	}

	var b strings.Builder
	last := len(links) - 1
	for i, l := range links {
		var actions []string
		if i == 0 {
			// Chain starter: id, phase, disruptive action, message.
			actions = append(actions, "id:"+strconv.Itoa(ruleIDBase), "phase:2")
			actions = append(actions, disruptive...)
			actions = append(actions, fmt.Sprintf("msg:'WAFIR %s'", escapeSecLangSingle(r.ID)))
		}
		for _, t := range l.transforms {
			actions = append(actions, "t:"+t)
		}
		if i != last {
			actions = append(actions, "chain")
		}
		indent := ""
		if i != 0 {
			indent = "    "
		}
		fmt.Fprintf(&b, "%sSecRule %s \"%s\" \"%s\"\n", indent, l.variable, escapeSecLang(l.operator), strings.Join(actions, ","))
	}
	return b.String(), nil
}

func seclangVariable(loc, param string) (string, error) {
	switch loc {
	case "query":
		if param != "" {
			return "ARGS_GET:" + param, nil
		}
		return "ARGS_GET", nil
	case "body":
		if param != "" {
			return "ARGS_POST:" + param, nil
		}
		return "ARGS_POST", nil
	case "header":
		if param != "" {
			return "REQUEST_HEADERS:" + param, nil
		}
		return "REQUEST_HEADERS", nil
	case "cookie":
		if param != "" {
			return "REQUEST_COOKIES:" + param, nil
		}
		return "REQUEST_COOKIES", nil
	case "path":
		return "REQUEST_FILENAME", nil
	case "method":
		return "REQUEST_METHOD", nil
	case "any":
		return "ARGS|REQUEST_HEADERS|REQUEST_COOKIES|REQUEST_FILENAME", nil
	default:
		return "", fmt.Errorf("wafir: unsupported match_location %q", loc)
	}
}

func seclangOperator(op, pattern string) (string, error) {
	switch op {
	case "regex":
		return "@rx " + pattern, nil
	case "contains":
		return "@contains " + pattern, nil
	case "equals":
		return "@streq " + pattern, nil
	case "begins_with":
		return "@beginsWith " + pattern, nil
	case "ends_with":
		return "@endsWith " + pattern, nil
	case "detect_sqli":
		return "@detectSQLi", nil
	case "detect_xss":
		return "@detectXSS", nil
	default:
		return "", fmt.Errorf("wafir: unsupported operator %q", op)
	}
}

func seclangAction(action string) ([]string, error) {
	switch action {
	case "block":
		return []string{"deny", "status:403"}, nil
	case "log":
		return []string{"pass", "log"}, nil
	case "challenge":
		// No portable "challenge" primitive in SecLang; the reference engine treats it as a
		// block for conformance (a real edge WAF substitutes its own challenge interstitial).
		return []string{"deny", "status:403"}, nil
	default:
		return nil, fmt.Errorf("wafir: unsupported action %q", action)
	}
}

func seclangTransforms(ts []string) ([]string, error) {
	if len(ts) == 0 {
		return []string{"none"}, nil
	}
	out := make([]string, 0, len(ts))
	for _, t := range ts {
		tf, err := seclangTransform(t)
		if err != nil {
			return nil, err
		}
		out = append(out, tf)
	}
	return out, nil
}

func seclangTransform(t string) (string, error) {
	switch t {
	case "none":
		return "none", nil
	case "url_decode":
		return "urlDecode", nil
	case "url_decode_uni":
		return "urlDecodeUni", nil
	case "html_entity_decode":
		return "htmlEntityDecode", nil
	case "lowercase":
		return "lowercase", nil
	case "compress_whitespace":
		return "compressWhitespace", nil
	case "remove_nulls":
		return "removeNulls", nil
	case "base64_decode":
		return "base64Decode", nil
	case "js_decode":
		return "jsDecode", nil
	case "normalize_path":
		return "normalizePath", nil
	default:
		return "", fmt.Errorf("wafir: unsupported transformation %q", t)
	}
}

func escapeSecLang(s string) string {
	return strings.ReplaceAll(s, `"`, `\"`)
}

// escapeSecLangSingle escapes a value for a single-quoted SecLang string that
// itself sits inside the double-quoted actions field (e.g. msg:'…'). It
// neutralizes every quote-breakout character — backslash, single and double
// quote — and flattens newlines that would otherwise end the rule line, so an
// attacker-influenced value (such as an imported rule's id) cannot break out of
// the quotes and inject further SecLang actions.
func escapeSecLangSingle(s string) string {
	return strings.NewReplacer(
		`\`, `\\`,
		`'`, `\'`,
		`"`, `\"`,
		"\n", " ",
		"\r", " ",
	).Replace(s)
}
