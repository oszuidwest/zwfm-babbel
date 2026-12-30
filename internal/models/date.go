package models

import (
	"database/sql/driver"
	"time"
)

// Date is a calendar day, serialized as YYYY-MM-DD without timezone conversion.
// Parsing and database reads use midnight UTC, because daylight saving time can
// skip local midnight.
type Date time.Time

// MarshalJSON implements json.Marshaler for a calendar date.
func (d Date) MarshalJSON() ([]byte, error) {
	return time.Time(d).AppendFormat([]byte(`"`), time.DateOnly+`"`), nil
}

// Value implements driver.Valuer without shifting the calendar day.
func (d Date) Value() (driver.Value, error) {
	return time.Time(d).Format(time.DateOnly), nil
}
