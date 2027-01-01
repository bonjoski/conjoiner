package mcp_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/bonjoski/conjoiner/pkg/gateway"
	"github.com/bonjoski/conjoiner/pkg/mcp"
	"github.com/bonjoski/conjoiner/pkg/token"
	"github.com/bonjoski/kit/logging"
	"github.com/bonjoski/kit/redact"
)

func TestConjoinerRedactionAndLogValue(t *testing.T) {
	wantHiddenBearer := "bearer-" + "synthetic-" + "secret-123"
	wantHiddenShimTok := "shim-" + "synthetic-" + "jwt-456"
	wantHiddenDPoP := "dpop-" + "synthetic-" + "proof-789"

	sec := redact.NewSecret(wantHiddenBearer)
	for _, rendered := range []string{
		sec.String(),
		fmt.Sprint(sec),
		fmt.Sprintf("%v", sec),
		fmt.Sprintf("%#v", sec),
	} {
		if rendered != "[REDACTED]" {
			t.Fatalf("expected [REDACTED], got %q", rendered)
		}
		if strings.Contains(rendered, wantHiddenBearer) {
			t.Fatalf("secret leaked in fmt output: %q", rendered)
		}
	}
	marshaled, err := json.Marshal(sec)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if string(marshaled) != `"[REDACTED]"` {
		t.Fatalf("expected JSON \"[REDACTED]\", got %s", marshaled)
	}

	dpopKey, err := token.GenerateDPoPKey()
	if err != nil {
		t.Fatalf("GenerateDPoPKey: %v", err)
	}
	defer dpopKey.Zeroize()

	httpCfg := mcp.LoopbackHTTPConfig{
		ListenAddr: "127.0.0.1:0",
		AuthToken:  wantHiddenBearer,
	}
	shimCfg := mcp.Config{
		TargetCommand: "echo",
		Token:         wantHiddenShimTok,
	}
	gwReq := gateway.ToolInvocationRequest{
		Token:     wantHiddenShimTok,
		DPoPProof: wantHiddenDPoP,
		ToolName:  "read_file",
		Action:    "read",
		Headers:   map[string]string{"Authorization": "Bearer " + wantHiddenBearer},
	}

	for _, format := range []string{"json", "text"} {
		var buf bytes.Buffer
		logger := logging.NewLogger(logging.Config{
			Format: format,
			Level:  slog.LevelInfo,
			Writer: &buf,
		})
		logger.Info("redaction check",
			slog.Any("http_cfg", httpCfg),
			slog.Any("shim_cfg", shimCfg),
			slog.Any("gw_req", gwReq),
			slog.Any("dpop_key", dpopKey),
			slog.Any("dpop_key_val", *dpopKey),
		)
		logged := buf.String()
		if !strings.Contains(logged, "[REDACTED]") {
			t.Fatalf("format %s: expected [REDACTED] in log output, got %q", format, logged)
		}
		for _, leaked := range []string{wantHiddenBearer, wantHiddenShimTok, wantHiddenDPoP} {
			if strings.Contains(logged, leaked) {
				t.Fatalf("format %s: secret %q leaked in log output: %q", format, leaked, logged)
			}
		}
	}
}
