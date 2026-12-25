package database

import (
	"context"
	"database/sql/driver"
	"strconv"
	"strings"
	"testing"
)

type fakeConn struct {
	mysqlConn
	open int
}

func (c *fakeConn) PrepareContext(context.Context, string) (driver.Stmt, error) {
	c.open++
	return &fakeStmt{conn: c}, nil
}

type fakeStmt struct {
	mysqlStmt
	conn *fakeConn
}

func (s *fakeStmt) Close() error {
	s.conn.open--
	return nil
}

func TestStmtCacheConnLimitsOpenStatements(t *testing.T) {
	t.Parallel()
	server := &fakeConn{}
	conn := &stmtCacheConn{server, map[string]openStmt{}}
	for i := range maxOpenStmts + 5 {
		if _, err := conn.PrepareContext(t.Context(), strconv.Itoa(i)); err != nil {
			t.Fatal(err)
		}
	}
	long, err := conn.PrepareContext(t.Context(), strings.Repeat("?", maxOpenStmtLength+1))
	if err != nil {
		t.Fatal(err)
	}
	if err := long.Close(); err != nil {
		t.Fatal(err)
	}
	if server.open != maxOpenStmts {
		t.Errorf("%d statements open, want %d", server.open, maxOpenStmts)
	}
}
