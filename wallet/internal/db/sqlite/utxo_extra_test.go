package sqlite

import (
	"context"
	"database/sql"
	"iter"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/btcsuite/btcwallet/wallet/internal/db"
	"github.com/btcsuite/btcwallet/wallet/internal/sql/sqlite/sqlc"
	"github.com/stretchr/testify/require"
)

// TestUtxoInfoFromSqliteRowInvalidOutputIndex verifies sqlite row decoding.
func TestUtxoInfoFromSqliteRowInvalidOutputIndex(t *testing.T) {
	t.Parallel()

	hash := chainhash.Hash{13}
	_, err := utxoInfoFromRow(
		hash[:], -1, 1000, []byte{0x57}, time.Unix(888, 0), false,
		sql.NullInt64{},
	)
	require.ErrorContains(t, err, "utxo output index")
}

// TestUtxoInfoFromSqliteRowInvalidBlockHeight verifies sqlite row decoding.
func TestUtxoInfoFromSqliteRowInvalidBlockHeight(t *testing.T) {
	t.Parallel()

	hash := chainhash.Hash{14}
	_, err := utxoInfoFromRow(
		hash[:], 0, 1000, []byte{0x58}, time.Unix(999, 0), false,
		sql.NullInt64{Int64: -1, Valid: true},
	)
	require.ErrorContains(t, err, "utxo block height")
}

// TestLoadUtxoViewQueryPlanScopedToWallet guards against scanning other
// wallets' credits before checking which wallet owns each transaction.
func TestLoadUtxoViewQueryPlanScopedToWallet(t *testing.T) {
	t.Parallel()

	// Arrange: Use the migrated schema without planner statistics. This
	// exposes the credit-first plan without populating a large wallet.
	store, closeStore := newTestStore(t)
	t.Cleanup(closeStore)

	// Act: Explain the complete view query used for hydration and
	// transactional refresh, supplying the wallet it must start from.
	rows, err := store.db.QueryContext(
		t.Context(), "EXPLAIN QUERY PLAN "+sqlc.LoadUtxoCacheRows, int64(2),
	)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, rows.Close()) })

	// Assert: The outer projection starts with wallet-keyed transactions.
	// An unrestricted credit scan visits other wallets before filtering.
	var walletSearch bool
	for rows.Next() {
		var (
			id, parent, unused int
			detail             string
		)

		require.NoError(t, rows.Scan(&id, &parent, &unused, &detail))

		if parent != 0 {
			continue
		}

		creditScan := detail == "SCAN u" || strings.HasPrefix(detail, "SCAN u ")
		require.False(t, creditScan, "unrestricted credit scan: %s", detail)

		walletSearch = walletSearch || (strings.HasPrefix(detail,
			"SEARCH t ") && strings.Contains(detail, "(wallet_id=?"))
	}

	require.NoError(t, rows.Err())
	require.True(t, walletSearch, "expected wallet-scoped transaction access")
}

// TestUtxoCacheReadsTimedLease verifies the expiry boundary without another
// transaction to remove the lease.
func TestUtxoCacheReadsTimedLease(t *testing.T) {
	t.Parallel()

	// Arrange: Load one published credit whose stored lease has a known
	// deadline. Pass the two reference times explicitly instead of sleeping.
	point := wire.OutPoint{Hash: chainhash.Hash{15}}
	deadline := time.Unix(1710001500, 0)
	query := db.GetUtxoQuery{WalletID: 1, OutPoint: point}

	var cache db.UtxoCache
	require.NoError(t, cache.Load(t.Context(), func(context.Context,
		db.ListWalletsQuery) iter.Seq2[db.WalletInfo, error] {

		return func(yield func(db.WalletInfo, error) bool) {
			yield(db.WalletInfo{ID: query.WalletID}, nil)
		}
	}, func(context.Context, uint32) (db.UtxoUpdate, error) {
		return db.UtxoUpdate{Rows: []db.UtxoCacheRow{
			{
				Info:      db.UtxoInfo{OutPoint: point},
				Published: true,
				HasLease:  true,
				ExpiresAt: sql.NullTime{Time: deadline, Valid: true},
			},
		}}, nil
	}))

	// Act: Read the same cached output just before the deadline and at
	// the expiry boundary, without any write or cleanup between reads.
	before, err := cache.GetUtxo(t.Context(), query, deadline.Add(-time.Second))
	require.NoError(t, err)
	atExpiry, err := cache.GetUtxo(t.Context(), query, deadline)
	require.NoError(t, err)

	// Assert: Expiration changes only the lock flag, and the same output
	// remains accessible through the point API in both reads.
	require.True(t, before.IsLocked)
	require.False(t, atExpiry.IsLocked)
}
