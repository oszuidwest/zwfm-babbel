package database

import (
	"context"
	"database/sql/driver"
)

const (
	// maxOpenStmts limits the open statements of one connection. MySQL and
	// MariaDB allow 16,382 on the whole server by default.
	maxOpenStmts = 50
	// maxOpenStmtLength keeps a filter with thousands of values from holding
	// megabytes on the server. Other statements stay below 1,000 bytes.
	maxOpenStmtLength = 2048
)

// stmtCacheConnector opens connections that keep their prepared statements.
//
// The driver prepares, runs and closes every statement with parameters, which
// takes two round trips. A statement that stays open takes one from its second
// use. The values are sent apart from the SQL text, so the server cannot keep
// them with the text, as it can with interpolateParams.
type stmtCacheConnector struct{ driver.Connector }

func (c stmtCacheConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &stmtCacheConn{conn.(mysqlConn), map[string]openStmt{}}, nil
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
	stmts map[string]openStmt
}

// PrepareContext returns the open statement for query, or prepares it. At the
// limit, it closes an arbitrary other statement.
func (c *stmtCacheConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if stmt, ok := c.stmts[query]; ok {
		return stmt, nil
	}
	prepared, err := c.mysqlConn.PrepareContext(ctx, query)
	if err != nil || len(query) > maxOpenStmtLength {
		return prepared, err
	}
	if len(c.stmts) == maxOpenStmts {
		for other, stmt := range c.stmts {
			_ = stmt.mysqlStmt.Close()
			delete(c.stmts, other)
			break
		}
	}
	stmt := openStmt{prepared.(mysqlStmt)}
	c.stmts[query] = stmt
	return stmt, nil
}

type mysqlStmt interface {
	driver.Stmt
	driver.NamedValueChecker
	driver.StmtExecContext
	driver.StmtQueryContext
}

// openStmt ignores the Close that database/sql sends after each use.
type openStmt struct{ mysqlStmt }

func (openStmt) Close() error { return nil }
