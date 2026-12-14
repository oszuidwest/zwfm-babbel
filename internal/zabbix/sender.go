// Package zabbix sends values to Zabbix trapper items with the sender
// protocol, the protocol of zabbix_sender.
package zabbix

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"time"
)

const (
	timeout = 10 * time.Second
	// maxReplyBytes bounds what a misbehaving server can make us read.
	maxReplyBytes = 64 << 10
)

var header = []byte("ZBXD\x01")

type item struct {
	Host  string `json:"host"`
	Key   string `json:"key"`
	Value string `json:"value"`
}

type request struct {
	Request string `json:"request"`
	Data    []item `json:"data"`
}

// failedCount finds the failed count in a reply such as
// "processed: 0; failed: 1; total: 1; seconds spent: 0.000055".
var failedCount = regexp.MustCompile(`failed: (\d+)`)

// Send delivers value to the trapper item key of host on address (host:port).
// It fails when Zabbix does not accept the value, as it does for an unknown
// host or key: Zabbix still answers "success" then, with a failed count.
func Send(ctx context.Context, address, host, key, value string) error {
	body, err := json.Marshal(request{Request: "sender data", Data: []item{{Host: host, Key: key, Value: value}}})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }() // The reply is read or the error returned by then.
	// The deadline bounds a slow server; closing on cancellation ends the
	// wait at once when Babbel stops.
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}

	frame := binary.LittleEndian.AppendUint64(append([]byte(nil), header...), uint64(len(body)))
	if _, err := conn.Write(append(frame, body...)); err != nil {
		return err
	}

	head := make([]byte, len(header)+8)
	if _, err := io.ReadFull(conn, head); err != nil {
		return fmt.Errorf("read reply header: %w", err)
	}
	if string(head[:len(header)]) != string(header) {
		return errors.New("reply is not a Zabbix protocol frame")
	}
	size := binary.LittleEndian.Uint64(head[len(header):])
	if size > maxReplyBytes {
		return fmt.Errorf("reply of %d bytes is too large", size)
	}
	reply := make([]byte, size)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return fmt.Errorf("read reply: %w", err)
	}
	var answer struct {
		Response string `json:"response"`
		Info     string `json:"info"`
	}
	if err := json.Unmarshal(reply, &answer); err != nil {
		return fmt.Errorf("parse reply: %w", err)
	}
	if m := failedCount.FindStringSubmatch(answer.Info); answer.Response != "success" || m == nil || m[1] != "0" {
		return fmt.Errorf("zabbix did not accept the value (check the host name and that the template is linked): %s %s", answer.Response, answer.Info)
	}
	return nil
}
