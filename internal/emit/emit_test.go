package emit

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEmitterJSONAndAuditLog(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	em, err := New(true, logPath)
	if err != nil {
		t.Fatal(err)
	}
	var outBuf, errBuf bytes.Buffer
	em.stdout = &outBuf
	em.stderr = &errBuf

	em.Info("should-not-appear")
	em.ErrInfo("should-not-appear-err")
	kv := map[string]any{"id": 1}
	em.Event("session_up", kv)
	// Event 不应污染调用方传入的 map
	if _, exists := kv["ev"]; exists {
		t.Fatal("Event 不应修改调用方传入的 map")
	}
	em.Close()

	if errBuf.Len() != 0 {
		t.Fatalf("JSON 模式下 stderr 不应有内容: %q", errBuf.String())
	}
	var rec map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(outBuf.Bytes()), &rec); err != nil {
		t.Fatalf("stdout JSON 解析失败: %v (%q)", err, outBuf.String())
	}
	if rec["ev"] != "session_up" || rec["id"].(float64) != 1 {
		t.Fatalf("事件内容不对: %v", rec)
	}

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(raw)) != strings.TrimSpace(outBuf.String()) {
		t.Fatalf("审计日志与 stdout 不一致: file=%q stdout=%q", string(raw), outBuf.String())
	}
}
