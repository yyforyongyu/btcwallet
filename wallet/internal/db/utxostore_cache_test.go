package db

import (
	"database/sql"
	"testing"
	"time"

	"github.com/btcsuite/btcd/chainhash/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/stretchr/testify/require"
)

// TestUtxoCacheRowSetAddressIsolatesNumericIndex verifies that SetAddress
// populates UtxoCacheRow.Account only for wallet-derived accounts, preventing
// numeric UTXO queries from matching coexisting imported accounts.
func TestUtxoCacheRowSetAddressIsolatesNumericIndex(t *testing.T) {
	t.Parallel()

	// Arrange: Build one derived account-0 UTXO row and one imported
	// account-0 UTXO row (pre-seeded with Account=0 to verify SetAddress clears
	// any prior numeric index value on imported rows).
	derivedRow := UtxoCacheRow{
		Info: UtxoInfo{
			OutPoint:    wire.OutPoint{Hash: chainhash.Hash{1}, Index: 0},
			AccountName: "default",
		},
		Published: true,
	}
	err := derivedRow.SetAddress(
		UtxoAddressShape{
			IsDerived:        true,
			DerivedAddressID: sqlNullInt64(1),
			AccountID:        sqlNullInt64(10),
			AccountIsDerived: sql.NullBool{Bool: true, Valid: true},
			AccountNumber:    sqlNullInt64(0),
		},
		int64(WitnessPubKey), sqlNullInt64(int64(KeyScopeBIP0084.Purpose)),
		sqlNullInt64(int64(KeyScopeBIP0084.Coin)), false,
	)
	require.NoError(t, err)

	importedRow := UtxoCacheRow{
		Info: UtxoInfo{
			OutPoint:    wire.OutPoint{Hash: chainhash.Hash{2}, Index: 0},
			AccountName: "ext-zero",
		},
		Published: true,
		Account:   sqlNullInt64(0),
	}
	err = importedRow.SetAddress(
		UtxoAddressShape{
			IsDerived:        true,
			DerivedAddressID: sqlNullInt64(2),
			AccountID:        sqlNullInt64(11),
			AccountIsDerived: sql.NullBool{Bool: false, Valid: true},
			AccountNumber:    sqlNullInt64(0),
		},
		int64(WitnessPubKey), sqlNullInt64(int64(KeyScopeBIP0084.Purpose)),
		sqlNullInt64(int64(KeyScopeBIP0084.Coin)), false,
	)
	require.NoError(t, err)

	update := UtxoUpdate{Rows: []UtxoCacheRow{derivedRow, importedRow}}
	update.prepareRows()

	cache := UtxoCache{wallets: map[uint32]*walletUtxoView{1: {}}}
	cache.wallets[1].apply(update)

	scope := KeyScopeBIP0084
	accountZero := uint32(0)
	importedName := "ext-zero"

	// Act: Query cached UTXOs by numeric account 0 and by imported account
	// name.
	byNumber, errNum := cache.ListUTXOs(t.Context(), ListUtxosQuery{
		WalletID: 1,
		Scope:    &scope,
		Account:  &accountZero,
	}, time.Now())
	byName, errName := cache.ListUTXOs(t.Context(), ListUtxosQuery{
		WalletID:    1,
		Scope:       &scope,
		AccountName: &importedName,
	}, time.Now())

	// Assert: Imported rows clear the numeric index so numeric filtering sees
	// only the derived row while name filtering returns the imported row.
	require.NoError(t, errNum)
	require.NoError(t, errName)
	require.False(t, importedRow.Account.Valid)
	require.Equal(t, sqlNullInt64(0), derivedRow.Account)
	require.Len(t, byNumber, 1)
	require.Equal(t, derivedRow.Info.OutPoint, byNumber[0].OutPoint)
	require.Len(t, byName, 1)
	require.Equal(t, importedRow.Info.OutPoint, byName[0].OutPoint)
}
