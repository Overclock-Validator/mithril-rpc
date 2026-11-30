package rpcserver

import (
	a "github.com/Overclock-Validator/mithril/pkg/addresses"
	"github.com/Overclock-Validator/mithril/pkg/sealevel"
	"github.com/gagliardetto/solana-go"
)

type accountsListTransaction struct {
	Signatures  []string             `json:"signatures"`
	AccountKeys []parsedAccountEntry `json:"accountKeys"`
}

type parsedAccountEntry struct {
	Pubkey   string `json:"pubkey"`
	Writable bool   `json:"writable"`
	Signer   bool   `json:"signer"`
	Source   string `json:"source"`
}

// transactionAccountsOnly turns a transaction rendered as json into the form
// of transactionDetails "accounts": its signatures, its account list with the
// looked-up ones, and balances without instructions or logs. As in Agave,
// reserved accounts count as read-only except in a legacy transaction.
func transactionAccountsOnly(transaction *historyTransactionResponse, showRewards bool) {
	raw, ok := transaction.Transaction.(historyRawTransaction)
	if !ok {
		return
	}
	message := raw.Message
	header, static := message.Header, message.AccountKeys
	legacy := message.AddressTableLookups == nil && message.TransactionConfig == nil
	var writableLookups, readonlyLookups []string
	if loaded := transaction.Meta.LoadedAddresses; loaded != nil {
		writableLookups, readonlyLookups = loaded.Writable, loaded.Readonly
	}
	called := make(map[int]bool, len(message.Instructions))
	for _, instruction := range message.Instructions {
		called[int(instruction.ProgramIdIndex)] = true
	}
	loader := solana.PublicKey(a.BpfLoaderUpgradeableAddr).String()
	hasLoader := false
	for _, key := range static {
		hasLoader = hasLoader || key.String() == loader
	}
	for _, key := range append(append([]string{}, writableLookups...), readonlyLookups...) {
		hasLoader = hasLoader || key == loader
	}
	writable := func(i int, key solana.PublicKey, requested bool) bool {
		return requested && (!called[i] || hasLoader) && (legacy || !everReserved(key))
	}
	signers := int(header.NumRequiredSignatures)
	out := accountsListTransaction{Signatures: raw.Signatures, AccountKeys: make([]parsedAccountEntry, 0, len(static)+len(writableLookups)+len(readonlyLookups))}
	for i, key := range static {
		requested := i < len(static)-int(header.NumReadonlyUnsignedAccounts)
		if i < signers {
			requested = i < signers-int(header.NumReadonlySignedAccounts)
		}
		out.AccountKeys = append(out.AccountKeys, parsedAccountEntry{Pubkey: key.String(), Writable: writable(i, key, requested), Signer: i < signers, Source: "transaction"})
	}
	for _, lookups := range []struct {
		keys     []string
		writable bool
	}{{writableLookups, true}, {readonlyLookups, false}} {
		for _, text := range lookups.keys {
			key, err := solana.PublicKeyFromBase58(text)
			out.AccountKeys = append(out.AccountKeys, parsedAccountEntry{Pubkey: text, Writable: err == nil && writable(len(out.AccountKeys), key, lookups.writable), Source: "lookupTable"})
		}
	}
	transaction.Transaction = out
	transaction.Meta.simple, transaction.Meta.showRewards = true, showRewards
}

// everReserved reports whether key is a reserved account once every pending
// reservation is active.
func everReserved(key solana.PublicKey) bool {
	_, reserved := sealevel.NewReservedAcctsSet[key]
	return reserved || sealevel.IsNativeProgram(key) || sealevel.IsSysvar(key) || key == solana.PublicKey(a.Secp256r1PrecompileAddr)
}
