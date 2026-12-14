//go:build !darwin && !linux

package prompt

import "context"

func showNativeDialog(ctx context.Context, body string) UserChoice {
	return ChoiceBlock
}
