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

func (c *fakeConn) PrepareContext(_ context.Context, query string) (driver.Stmt, error) {
	c.open++
	return &fakeStmt{conn: c, values: strings.Count(query, "?")}, nil
}

type fakeStmt struct {
	mysqlStmt
	conn   *fakeConn
	values int
}

func (s *fakeStmt) NumInput() int { return s.values }

func (s *fakeStmt) Close() error {
	s.conn.open--
	return nil
}

func TestStmtCacheConnLimitsIdleStatements(t *testing.T) {
	t.Parallel()
	var many []string
	for i := range maxIdleStmts + 5 {
		many = append(many, strconv.Itoa(i))
	}
	for _, tt := range []struct {
		name    string
		queries []string
		want    int
	}{
		{"different statements", many, maxIdleStmts},
		{"the same statement twice at once", []string{"a", "a"}, 1},
		{"too many values", []string{strings.Repeat("?", maxIdleStmtValues+1)}, 0},
	} {
		server := &fakeConn{}
		conn := &stmtCacheConn{server, map[string]*cachedStmt{}}
		var stmts []driver.Stmt
		for _, query := range tt.queries {
			stmt, err := conn.PrepareContext(t.Context(), query)
			if err != nil {
				t.Fatal(err)
			}
			stmts = append(stmts, stmt)
		}
		if server.open != len(stmts) {
			t.Errorf("%s: %d open while in use, want %d", tt.name, server.open, len(stmts))
		}
		for _, stmt := range stmts {
			if err := stmt.Close(); err != nil {
				t.Fatal(err)
			}
		}
		if server.open != tt.want {
			t.Errorf("%s: %d open after use, want %d", tt.name, server.open, tt.want)
		}
	}
}
