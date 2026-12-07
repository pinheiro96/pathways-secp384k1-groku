module groku/bigcurvebench

go 1.26

require (
	github.com/btcsuite/btcd/btcec/v2 v2.3.4
	github.com/roasbeef/finneycurves v0.0.0
)

require (
	github.com/btcsuite/btcd/chaincfg/chainhash v1.0.1 // indirect
	github.com/decred/dcrd/crypto/blake256 v1.0.0 // indirect
	github.com/decred/dcrd/dcrec/secp256k1/v4 v4.0.1 // indirect
)

replace github.com/roasbeef/finneycurves => ./secp384k1
