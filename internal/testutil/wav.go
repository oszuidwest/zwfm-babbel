package testutil

import "encoding/binary"

// WAV returns a mono 16-bit WAV of the given number of samples at rate Hz.
// Its fmt chunk, which ends at byte 36, carries the format tag (1 is PCM).
func WAV(tag uint16, rate, samples int) []byte {
	data := make([]byte, 44+2*samples)
	copy(data, "RIFF")
	binary.LittleEndian.PutUint32(data[4:], uint32(len(data)-8)) //nolint:gosec // Small test fixtures.
	copy(data[8:], "WAVEfmt ")
	binary.LittleEndian.PutUint32(data[16:], 16)
	binary.LittleEndian.PutUint16(data[20:], tag)
	binary.LittleEndian.PutUint16(data[22:], 1)
	binary.LittleEndian.PutUint32(data[24:], uint32(rate))   //nolint:gosec // Small test fixtures.
	binary.LittleEndian.PutUint32(data[28:], uint32(2*rate)) //nolint:gosec // Small test fixtures.
	binary.LittleEndian.PutUint16(data[32:], 2)
	binary.LittleEndian.PutUint16(data[34:], 16)
	copy(data[36:], "data")
	binary.LittleEndian.PutUint32(data[40:], uint32(2*samples)) //nolint:gosec // Small test fixtures.
	return data
}
