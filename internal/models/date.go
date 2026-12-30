package models

import (
	"database/sql/driver"
	"time"
)

// Date is a calendar day, serialized as YYYY-MM-DD without timezone conversion.
// It holds midnight UTC, as the database driver returns it: local midnight does
// not exist on a day when daylight saving time starts at 00:00.
type Date time.Time

// MarshalJSON implements json.Marshaler for a calendar date.
func (d Date) MarshalJSON() ([]byte, error) {
	return time.Time(d).AppendFormat([]byte(`"`), time.DateOnly+`"`), nil
}

// Value implements driver.Valuer without shifting the calendar day.
func (d Date) Value() (driver.Value, error) {
	return time.Time(d).Format(time.DateOnly), nil
}
