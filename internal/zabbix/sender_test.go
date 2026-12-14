package zabbix

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"testing"
)

// serveOnce answers one sender request with info and hands the request
// frame to got.
func serveOnce(t *testing.T, info string, got chan<- string) string {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		head := make([]byte, 13)
		if _, err := io.ReadFull(conn, head); err != nil {
			return
		}
		body := make([]byte, binary.LittleEndian.Uint64(head[5:]))
		if _, err := io.ReadFull(conn, body); err != nil {
			return
		}
		got <- string(head[:5]) + string(body)
		answer, _ := json.Marshal(map[string]string{"response": "success", "info": info})
		frame := binary.LittleEndian.AppendUint64([]byte("ZBXD\x01"), uint64(len(answer)))
		_, _ = conn.Write(append(frame, answer...))
	}()
	return l.Addr().String()
}

func TestSend(t *testing.T) {
	for _, tc := range []struct {
		info    string
		wantErr bool
	}{
		{"processed: 1; failed: 0; total: 1; seconds spent: 0.000051", false},
		// Zabbix answers "success" for an unknown host or key too.
		{"processed: 0; failed: 1; total: 1; seconds spent: 0.000051", true},
	} {
		got := make(chan string, 1)
		address := serveOnce(t, tc.info, got)
		err := Send(t.Context(), address, "babbel", "babbel.status", `{"alerts":[]}`)
		if (err != nil) != tc.wantErr {
			t.Fatalf("%s: err = %v, want error %v", tc.info, err, tc.wantErr)
		}
		const want = "ZBXD\x01" + `{"request":"sender data","data":[{"host":"babbel","key":"babbel.status","value":"{\"alerts\":[]}"}]}`
		if req := <-got; req != want {
			t.Fatalf("request = %q, want %q", req, want)
		}
	}
}
