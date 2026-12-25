package database

import (
	"context"
	"database/sql/driver"
)

const (
	// maxIdleStmts limits the statements that one connection keeps open. MySQL
	// and MariaDB allow 16,382 on the whole server by default.
	maxIdleStmts = 50
	// maxIdleStmtValues limits the memory that a kept statement holds on the
	// server: about 100 KB for this many values.
	maxIdleStmtValues = 100
)

// stmtCacheConnector opens connections that keep their prepared statements.
//
// The driver prepares, runs and closes every statement with parameters, which
// takes two round trips. A statement that stays open takes one from its second
// use. The values stay out of the SQL text, unlike with interpolateParams.
type stmtCacheConnector struct{ driver.Connector }

func (c stmtCacheConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &stmtCacheConn{conn.(mysqlConn), map[string]*cachedStmt{}}, nil
}

// mysqlConn lists the optional interfaces that database/sql looks for.
type mysqlConn interface {
	driver.Conn
	driver.ConnBeginTx
	driver.ConnPrepareContext
	driver.ExecerContext
	driver.NamedValueChecker
	driver.Pinger
	driver.QueryerContext
	driver.SessionResetter
	driver.Validator
}

type stmtCacheConn struct {
	mysqlConn
	idle map[string]*cachedStmt
}

// PrepareContext takes the idle statement for query, or prepares one.
func (c *stmtCacheConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if stmt, ok := c.idle[query]; ok {
		delete(c.idle, query)
		return stmt, nil
	}
	stmt, err := c.mysqlConn.PrepareContext(ctx, query)
	if err != nil || stmt.NumInput() > maxIdleStmtValues {
		return stmt, err
	}
	return &cachedStmt{stmt.(mysqlStmt), c, query}, nil
}

type mysqlStmt interface {
	driver.Stmt
	driver.NamedValueChecker
	driver.StmtExecContext
	driver.StmtQueryContext
}

type cachedStmt struct {
	mysqlStmt
	conn  *stmtCacheConn
	query string
}

// Close keeps the statement open for the next use of its query. Above the
// limit, it closes an arbitrary idle statement.
func (s *cachedStmt) Close() error {
	idle := s.conn.idle
	if _, ok := idle[s.query]; ok {
		return s.mysqlStmt.Close()
	}
	idle[s.query] = s
	if len(idle) > maxIdleStmts {
		for query, stmt := range idle {
			delete(idle, query)
			return stmt.mysqlStmt.Close()
		}
	}
	return nil
}
