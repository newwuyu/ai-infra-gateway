package crypto

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
)

var (
	rePrivateKey = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	reBearer     = regexp.MustCompile(`(?i)(bearer\s+)[a-zA-Z0-9\-._~+/]+=*`)
	reAgwToken   = regexp.MustCompile(`agw_[a-zA-Z0-9\-_]{12,}`)
	reDSNPass    = regexp.MustCompile(`([a-zA-Z0-9._-]+):([^@\s/]+)@(tcp\(|unix\()`)
	reKVSecret   = regexp.MustCompile(`(?i)((?:password|passwd|pwd|secret|api_?key|access_?key|token)\s*[:=]\s*["']?)([^\s"',;}{]+)`)
	reAWSAccess  = regexp.MustCompile(`AKIA[0-9A-Z]{16}`)
	reOpenAIKey  = regexp.MustCompile(`sk-[a-zA-Z0-9\-_]{20,}`)
)

// RedactSecrets scrubs PEM keys, DSN passwords, tokens, and common secret patterns from text.
func RedactSecrets(s string, extraSecrets ...string) string {
	if s == "" {
		return s
	}
	out := s
	for _, sec := range extraSecrets {
		if len(sec) >= 4 {
			out = strings.ReplaceAll(out, sec, "[REDACTED]")
		}
	}
	out = rePrivateKey.ReplaceAllString(out, "[REDACTED_PRIVATE_KEY]")
	out = reAgwToken.ReplaceAllString(out, "agw_[REDACTED]")
	out = reBearer.ReplaceAllString(out, "${1}[REDACTED]")
	out = reDSNPass.ReplaceAllString(out, "${1}:[REDACTED]@${3}")
	out = reKVSecret.ReplaceAllString(out, "${1}[REDACTED]")
	out = reAWSAccess.ReplaceAllString(out, "AKIA[REDACTED]")
	out = reOpenAIKey.ReplaceAllString(out, "sk-[REDACTED]")
	return out
}

// MaskColumnValue masks a cell value based on strategy.
func MaskColumnValue(val string, strategy string) string {
	if val == "" {
		return val
	}
	switch strings.ToLower(strings.TrimSpace(strategy)) {
	case "redact", "hide", "":
		return "[REDACTED]"
	case "phone_mask":
		if len(val) >= 7 {
			return val[:3] + "****" + val[len(val)-4:]
		}
		return "****"
	case "email_mask":
		parts := strings.SplitN(val, "@", 2)
		if len(parts) != 2 {
			return "***@***"
		}
		local := parts[0]
		if len(local) <= 1 {
			return "*@" + parts[1]
		}
		if len(local) == 2 {
			return local[:1] + "*@" + parts[1]
		}
		return local[:2] + "***@" + parts[1]
	case "id_card_mask":
		if len(val) >= 10 {
			return val[:4] + strings.Repeat("*", len(val)-8) + val[len(val)-4:]
		}
		return "****"
	case "hash":
		sum := sha256.Sum256([]byte(val))
		return "sha256:" + hex.EncodeToString(sum[:])[:12]
	default:
		return "[REDACTED]"
	}
}

// TruncateString limits string length cleanly for audit summaries / output caps.
func TruncateString(s string, maxBytes int) (string, bool) {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s, false
	}
	return s[:maxBytes] + "\n... [TRUNCATED]", true
}
