package replay

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Overclock-Validator/mithril/pkg/turbine"
	"github.com/stretchr/testify/require"
)

// A slot the spool has dropped is read from the kept blocks; the spool wins
// when both hold it, and a damaged spool file is an error, not a fallback.
func TestReadSpooledSlotFallsBackToKeptBlocks(t *testing.T) {
	spoolDir, kept := t.TempDir(), t.TempDir()
	write := func(dir string, slot uint64, payload byte) {
		spool, err := turbine.OpenShredSpool(dir, 1<<20)
		require.NoError(t, err)
		spool.Append(slot, []byte{payload})
		spool.Close()
	}
	write(spoolDir, 7, 1)
	write(kept, 7, 2)
	write(kept, 8, 3)

	packets, err := ReadSpooledSlot(7, spoolDir, kept)
	require.NoError(t, err)
	require.Equal(t, [][]byte{{1}}, packets)
	packets, err = ReadSpooledSlot(8, spoolDir, "", kept)
	require.NoError(t, err)
	require.Equal(t, [][]byte{{3}}, packets)

	_, err = ReadSpooledSlot(9, spoolDir, kept)
	require.ErrorIs(t, err, os.ErrNotExist)
	require.ErrorContains(t, err, spoolDir)
	_, err = ReadSpooledSlot(9, spoolDir)
	require.ErrorIs(t, err, os.ErrNotExist)

	// The compact form is read when neither directory has the raw file.
	archive := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(archive, turbine.CompactFileName(9)), []byte("junk"), 0o644))
	_, err = ReadSpooledSlot(9, spoolDir, kept, archive)
	require.ErrorContains(t, err, "compact block")
	require.NoError(t, os.WriteFile(filepath.Join(spoolDir, turbine.SpoolFileName(8)), []byte("junk"), 0o644))
	_, err = ReadSpooledSlot(8, spoolDir, kept)
	require.ErrorContains(t, err, "not a shred spool file")
}

// MITHRIL_TEST_SHRED_DIR, when set, measures a directory of real spooled
// slots: raw and compact size, and the time to turn each form into a block.
func TestMeasureSpooledSlotFormats(t *testing.T) {
	dir := os.Getenv("MITHRIL_TEST_SHRED_DIR")
	if dir == "" {
		t.Skip("set MITHRIL_TEST_SHRED_DIR to a directory of spooled slots")
	}
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	var slots, shreds, dataShreds, txs int
	var rawBytes, compactBytes, dataBytes int64
	var readRaw, decodeRaw, readCompact, decodeCompact, encode time.Duration
	for i := len(entries) - 1; i >= 0 && slots < 400; i-- {
		slot, ok := turbine.SpoolSlotFromName(entries[i].Name())
		if !ok {
			continue
		}
		path := filepath.Join(dir, entries[i].Name())
		start := time.Now()
		packets, err := turbine.ReadSpoolFile(path)
		if err != nil {
			continue
		}
		readRaw += time.Since(start)
		start = time.Now()
		block, err := turbine.BlockFromSpooledPackets(slot, packets)
		if err != nil {
			continue
		}
		decodeRaw += time.Since(start)
		start = time.Now()
		encoded, err := turbine.EncodeCompactSlot(slot, packets)
		require.NoError(t, err)
		encode += time.Since(start)
		start = time.Now()
		compact, err := turbine.DecodeCompactSlot(encoded)
		require.NoError(t, err)
		readCompact += time.Since(start)
		start = time.Now()
		again, err := turbine.BlockFromSpooledPackets(slot, compact)
		require.NoError(t, err)
		decodeCompact += time.Since(start)
		require.Equal(t, block.Blockhash, again.Blockhash)
		info, _ := entries[i].Info()
		slots++
		shreds += len(packets)
		dataShreds += len(compact)
		txs += len(block.Transactions)
		rawBytes += info.Size()
		compactBytes += int64(len(encoded))
		for _, packet := range compact {
			dataBytes += int64(len(packet))
		}
	}
	require.NotZero(t, slots)
	per := func(d time.Duration) float64 { return float64(d.Microseconds()) / float64(slots) / 1000 }
	t.Logf("slots %d | per slot: %d packets (%d data shreds), %d transactions", slots, shreds/slots, dataShreds/slots, txs/slots)
	t.Logf("bytes per slot: raw %d | data shreds uncompressed %d | compact %d (%.1f%% of raw)", rawBytes/int64(slots), dataBytes/int64(slots), compactBytes/int64(slots), 100*float64(compactBytes)/float64(rawBytes))
	t.Logf("ms per slot: raw read %.2f + assemble and decode %.2f | compact decompress %.2f + assemble and decode %.2f | compacting %.2f", per(readRaw), per(decodeRaw), per(readCompact), per(decodeCompact), per(encode))
}

// A running node appends to the files queries read: a record only partly
// written is left out, and whether the rest is a whole block is the decoder's
// question.
func TestReadSpooledSlotSkipsAPartlyWrittenRecord(t *testing.T) {
	dir := t.TempDir()
	spool, err := turbine.OpenShredSpool(dir, 1<<20)
	require.NoError(t, err)
	spool.Append(7, []byte("one"))
	spool.Append(7, []byte("two"))
	spool.Close()
	path := filepath.Join(dir, turbine.SpoolFileName(7))
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.NoError(t, os.Truncate(path, info.Size()-1))
	packets, err := ReadSpooledSlot(7, dir)
	require.NoError(t, err)
	require.Equal(t, [][]byte{[]byte("one")}, packets)
}
