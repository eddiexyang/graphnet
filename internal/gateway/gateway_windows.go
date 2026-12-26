package gateway

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf16"

	"github.com/eddiexyang/graphnet/internal/model"
)

// applyPlatform: Windows has no SNAT gateway, and a subnet in off mode needs
// no rules. The firewall rules an Agent from before route mode was removed
// added for it are removed.
func applyPlatform(ctx context.Context, id model.ID, entries []Entry) error {
	for _, e := range entries {
		if e.Mode == model.GatewaySNAT {
			return errors.New("SNAT gateway mode is supported only on Linux; use off on Windows")
		}
	}
	group := "GraphNet-Gateway-" + string(id)
	script := fmt.Sprintf(`
$ErrorActionPreference = 'Stop'
$group = '%s'
Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object { $_.Group -eq $group } | Remove-NetFirewallRule -ErrorAction Stop
`, group)
	// UTF-16 EncodedCommand prevents command-line quoting from interpreting data.
	encoded := utf16.Encode([]rune("Invoke-Expression ([Console]::In.ReadToEnd())"))
	bytes := make([]byte, 2*len(encoded))
	for i, u := range encoded {
		binary.LittleEndian.PutUint16(bytes[2*i:], u)
	}
	_, err := command(ctx, "powershell.exe", script, "-NoProfile", "-NonInteractive", "-EncodedCommand", base64.StdEncoding.EncodeToString(bytes))
	return err
}
