package mcp

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bonjoski/conjoiner/pkg/ledger"
)

type ctxRecordingLedger struct {
	mu         sync.Mutex
	recordCtxs []context.Context
	rejectCtxs []context.Context
	rejectErrs []error
}

func (l *ctxRecordingLedger) Record(ctx context.Context, intent ledger.IntentRecord) (*ledger.SignedIntentReceipt, error) {
	l.mu.Lock()
	l.recordCtxs = append(l.recordCtxs, ctx)
	l.mu.Unlock()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return &ledger.SignedIntentReceipt{ReceiptID: "rcpt-test-123"}, nil
}

func (l *ctxRecordingLedger) RecordRejection(ctx context.Context, intent ledger.IntentRecord) (*ledger.CryptographicRejectionProof, error) {
	l.mu.Lock()
	l.rejectCtxs = append(l.rejectCtxs, ctx)
	l.rejectErrs = append(l.rejectErrs, ctx.Err())
	l.mu.Unlock()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return &ledger.CryptographicRejectionProof{
		Receipt: &ledger.SignedIntentReceipt{ReceiptID: "rcpt-rej-123"},
	}, nil
}

func (l *ctxRecordingLedger) VerifySession(string) ([]*ledger.SignedIntentReceipt, error) {
	return nil, nil
}
func (l *ctxRecordingLedger) GetReceipts(string) ([]*ledger.SignedIntentReceipt, error) {
	return nil, nil
}
func (l *ctxRecordingLedger) Close() error                { return nil }
func (l *ctxRecordingLedger) PublicKey() *mldsa.PublicKey { return nil }

type ctxPresenceChecker struct {
	mu       sync.Mutex
	ctxs     []context.Context
	forceErr error
}

func (p *ctxPresenceChecker) CheckPresence(ctx context.Context) error {
	p.mu.Lock()
	p.ctxs = append(p.ctxs, ctx)
	err := p.forceErr
	p.mu.Unlock()
	if err != nil {
		return err
	}
	return ctx.Err()
}

type ctxKey struct{}

func TestTransportShimContextPropagation(t *testing.T) {
	type sentinel string
	const wantVal sentinel = "shim-trace-ok"

	l := &ctxRecordingLedger{}
	p := &ctxPresenceChecker{forceErr: errors.New("workstation locked")}
	shim, err := NewTransportShim(Config{
		TargetCommand:           "/bin/cat",
		AllowedScopes:           []string{"tool:exec:echo"},
		AllowedMCPTools:         []string{"echo"},
		SessionID:               "sess-ctx-test",
		Ledger:                  l,
		RequireHardwarePresence: true,
		PresenceChecker:         p,
	})
	if err != nil {
		t.Fatalf("NewTransportShim: %v", err)
	}

	parentCtx, cancel := context.WithCancel(context.WithValue(context.Background(), ctxKey{}, wantVal))
	defer cancel()

	// Exercise Run() with a real child process and cancelled context propagation.
	pr, pw := io.Pipe()
	var clientOut, clientErr bytes.Buffer
	runDone := make(chan error, 1)
	go func() {
		runDone <- shim.Run(parentCtx, pr, &clientOut, &clientErr)
	}()

	// Send a tools/call frame so CheckPresence and recordSIR execute inside Run's ctx.
	callFrame := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}` + "\n"
	if _, err := pw.Write([]byte(callFrame)); err != nil {
		t.Fatalf("write call frame: %v", err)
	}

	// Wait briefly for the frame to be processed, then cancel parentCtx and close pipe.
	deadline := time.Now().Add(2 * time.Second)
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for time.Now().Before(deadline) {
		p.mu.Lock()
		n := len(p.ctxs)
		p.mu.Unlock()
		if n > 0 {
			break
		}
		<-ticker.C
	}

	cancel()
	_ = pw.Close()

	select {
	case err := <-runDone:
		if err != nil {
			t.Logf("shim.Run exited after cancel: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("shim.Run did not exit promptly after context cancellation")
	}

	l.mu.Lock()
	if len(l.recordCtxs) == 0 {
		l.mu.Unlock()
		t.Fatal("expected ledger.Record to be called during buildChildEnv/tool call")
	}
	for i, c := range l.recordCtxs {
		if got := c.Value(ctxKey{}); got != wantVal {
			l.mu.Unlock()
			t.Fatalf("recordCtxs[%d] missing caller context value: got %v, want %v", i, got, wantVal)
		}
	}
	l.mu.Unlock()

	p.mu.Lock()
	if len(p.ctxs) == 0 {
		p.mu.Unlock()
		t.Fatal("expected PresenceChecker.CheckPresence to be called")
	}
	for i, c := range p.ctxs {
		if got := c.Value(ctxKey{}); got != wantVal {
			p.mu.Unlock()
			t.Fatalf("presence ctxs[%d] missing caller context value: got %v, want %v", i, got, wantVal)
		}
		if !errors.Is(c.Err(), context.Canceled) {
			p.mu.Unlock()
			t.Fatalf("presence ctxs[%d] expected context.Canceled after cancel, got %v", i, c.Err())
		}
	}
	p.mu.Unlock()

	// Verify HandleInboundLine and HandleOutboundLine do NOT hold a stale cancelled runCtx after Run() returns.
	outBuf := &bytes.Buffer{}
	shim.HandleInboundLine([]byte(strings.TrimSpace(callFrame)), nil, outBuf)
	p.mu.Lock()
	if len(p.ctxs) < 2 {
		p.mu.Unlock()
		t.Fatal("expected HandleInboundLine to invoke PresenceChecker")
	}
	if err := p.ctxs[len(p.ctxs)-1].Err(); err != nil {
		p.mu.Unlock()
		t.Fatalf("expected HandleInboundLine after Run() to not use stale cancelled ctx, got %v", p.ctxs[len(p.ctxs)-1].Err())
	}
	p.mu.Unlock()

	// Also verify recordSIR used WithoutCancel with timeout when recording rejection on cancelled ctx,
	// and HandleOutboundLine works cleanly post-Run without stale cancelled ctx.
	l.mu.Lock()
	if len(l.rejectCtxs) == 0 {
		l.mu.Unlock()
		t.Fatal("expected ledger.RecordRejection to be called on presence denial")
	}
	for i, c := range l.rejectCtxs {
		if err := l.rejectErrs[i]; err != nil {
			l.mu.Unlock()
			t.Fatalf("rejectCtxs[%d] expected non-cancelled WAL context via WithoutCancel during call, got %v", i, err)
		}
		if _, hasDeadline := c.Deadline(); !hasDeadline {
			l.mu.Unlock()
			t.Fatalf("rejectCtxs[%d] expected bounded deadline for WAL persistence", i)
		}
	}
	l.mu.Unlock()

	outLine := shim.HandleOutboundLine([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`))
	if len(outLine) == 0 {
		t.Fatal("expected non-empty HandleOutboundLine output post-Run")
	}
}

func TestPipeClientToServerAbortsOnCanceledContext(t *testing.T) {
	l := &ctxRecordingLedger{}
	shim, err := NewTransportShim(Config{
		TargetCommand:   "/bin/cat",
		AllowedScopes:   []string{"tool:exec:echo"},
		AllowedMCPTools: []string{"echo"},
		SessionID:       "sess-cancel-pipe",
		Ledger:          l,
	})
	if err != nil {
		t.Fatalf("NewTransportShim: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	var serverIn, clientOut bytes.Buffer
	callFrame := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}` + "\n"
	err = shim.pipeClientToServer(ctx, strings.NewReader(callFrame), &serverIn, &clientOut)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from pipeClientToServer, got %v", err)
	}
	if serverIn.Len() != 0 {
		t.Fatalf("expected nothing forwarded to serverIn on canceled ctx, got %q", serverIn.String())
	}

	// Verify recordSIR persists audit/rejection even when caller ctx is already canceled.
	rcpt := shim.recordSIR(ctx, "sess-cancel-pipe", "echo", "", nil, ledger.VerdictDenyScope, "canceled test")
	if rcpt == "" {
		t.Fatal("expected recordSIR to succeed with WithoutCancel WAL context even when caller ctx is canceled")
	}
	l.mu.Lock()
	if len(l.rejectErrs) != 1 || l.rejectErrs[0] != nil {
		l.mu.Unlock()
		t.Fatalf("expected 1 non-canceled rejectCtx during call, got %v", l.rejectErrs)
	}
	l.mu.Unlock()
}

func TestTransportShimNonLIFOOverlappingRuns(t *testing.T) {
	shim, err := NewTransportShim(Config{
		TargetCommand: "/bin/cat",
		AllowedScopes: []string{"tool:exec:echo"},
	})
	if err != nil {
		t.Fatalf("NewTransportShim: %v", err)
	}

	type k struct{}
	ctxA, cancelA := context.WithCancel(context.WithValue(context.Background(), k{}, "runA"))
	defer cancelA()
	ctxB, cancelB := context.WithCancel(context.WithValue(context.Background(), k{}, "runB"))
	defer cancelB()

	prA, pwA := io.Pipe()
	prB, pwB := io.Pipe()
	doneA := make(chan error, 1)
	doneB := make(chan error, 1)

	go func() {
		var outA, errA bytes.Buffer
		doneA <- shim.Run(ctxA, prA, &outA, &errA)
	}()
	// Wait until Run(A) is registered.
	deadline := time.Now().Add(2 * time.Second)
	tickerA := time.NewTicker(5 * time.Millisecond)
	defer tickerA.Stop()
	for time.Now().Before(deadline) {
		if shim.lifecycleCtx().Value(k{}) == "runA" {
			break
		}
		<-tickerA.C
	}

	go func() {
		var outB, errB bytes.Buffer
		doneB <- shim.Run(ctxB, prB, &outB, &errB)
	}()
	deadline = time.Now().Add(2 * time.Second)
	tickerB := time.NewTicker(5 * time.Millisecond)
	defer tickerB.Stop()
	for time.Now().Before(deadline) {
		if shim.lifecycleCtx().Value(k{}) == "runB" {
			break
		}
		<-tickerB.C
	}

	// Finish Run(A) FIRST (non-LIFO). Active runB must remain in lifecycleCtx().
	cancelA()
	_ = pwA.Close()
	select {
	case err := <-doneA:
		if err != nil {
			t.Logf("Run(A) exited after cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run(A) did not exit")
	}

	if got := shim.lifecycleCtx().Value(k{}); got != "runB" {
		t.Fatalf("expected active runB to remain in lifecycleCtx after non-LIFO Run(A) exit, got %v", got)
	}

	// Now finish Run(B). lifecycleCtx() must fall back to clean Background() (nil value).
	cancelB()
	_ = pwB.Close()
	select {
	case err := <-doneB:
		if err != nil {
			t.Logf("Run(B) exited after cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run(B) did not exit")
	}

	if got := shim.lifecycleCtx().Value(k{}); got != nil {
		t.Fatalf("expected lifecycleCtx to be cleared after all Runs exit, got %v", got)
	}
}
