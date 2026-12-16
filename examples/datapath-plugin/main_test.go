// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"syscall"
	"testing"

	"github.com/cilium/ebpf"

	"github.com/cilium/cilium/api/v1/datapathplugins"
)

func TestInstrumentErrorLogAttrs(t *testing.T) {
	req := &datapathplugins.InstrumentCollectionRequest{Cookie: "test-cookie"}

	t.Run("verifier error includes full verifier log", func(t *testing.T) {
		ve := &ebpf.VerifierError{
			Cause: syscall.EINVAL,
			Log: []string{
				"0: (85) call unknown#0",
				"bad address",
			},
		}
		err := fmt.Errorf("loading collection for cil_from_container: %w", ve)

		if strings.Contains(err.Error(), "0: (85) call unknown#0") {
			t.Fatalf("expected compact Error() to omit earlier verifier lines, got %q", err.Error())
		}

		var buf bytes.Buffer
		logger := slog.New(slog.NewJSONHandler(&buf, nil))
		logger.Error("InstrumentCollection()", instrumentErrorLogAttrs("1.20.0", req, err)...)

		var entry map[string]any
		if uerr := json.Unmarshal(buf.Bytes(), &entry); uerr != nil {
			t.Fatalf("unmarshaling log line: %v", uerr)
		}

		vlog, ok := entry[logKeyVerifierLog].(string)
		if !ok {
			t.Fatalf("expected %q field in log entry, got %#v", logKeyVerifierLog, entry)
		}
		for _, want := range ve.Log {
			if !strings.Contains(vlog, want) {
				t.Errorf("verifierLog %q does not contain %q", vlog, want)
			}
		}
	})

	t.Run("non-verifier error omits verifier log", func(t *testing.T) {
		var buf bytes.Buffer
		logger := slog.New(slog.NewJSONHandler(&buf, nil))
		logger.Error("InstrumentCollection()", instrumentErrorLogAttrs("1.20.0", req, errors.New("plain failure"))...)

		var entry map[string]any
		if uerr := json.Unmarshal(buf.Bytes(), &entry); uerr != nil {
			t.Fatalf("unmarshaling log line: %v", uerr)
		}
		if _, exists := entry[logKeyVerifierLog]; exists {
			t.Fatalf("did not expect %q field for non-verifier error: %#v", logKeyVerifierLog, entry)
		}
	})
}
