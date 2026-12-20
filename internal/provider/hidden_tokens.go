package provider

import (
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// Stream Security answers null for an ingest token or template URL the caller may not read.
const hiddenTokenHint = "The provider's credentials can't read ingest tokens: use a full-access API token, or sign in as a workspace admin."

// requireTokens reports false, with one error naming them, when the account has no value for any of fields.
func requireTokens(account map[string]interface{}, cloudAccountID string, diags *diag.Diagnostics, fields ...string) bool {
	var missing []string
	for _, field := range fields {
		if s, _ := account[field].(string); s == "" {
			missing = append(missing, field)
		}
	}
	if len(missing) == 0 {
		return true
	}
	diags.AddError("Missing ingest token", fmt.Sprintf("Stream Security returned no %s for account %s. %s", strings.Join(missing, ", "), cloudAccountID, hiddenTokenHint))
	return false
}

// keptToken is the value Stream Security returned, or the one already in state when it returned none.
func keptToken(v interface{}, prior types.String) types.String {
	if s, ok := v.(string); ok {
		return types.StringValue(s)
	}
	if prior.IsUnknown() {
		return types.StringNull()
	}
	return prior
}
