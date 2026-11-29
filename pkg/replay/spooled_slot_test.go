package replay

import (
	"os"
	"path/filepath"
	"testing"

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

	require.NoError(t, os.WriteFile(filepath.Join(spoolDir, turbine.SpoolFileName(8)), []byte("junk"), 0o644))
	_, err = ReadSpooledSlot(8, spoolDir, kept)
	require.ErrorContains(t, err, "not a shred spool file")
}
