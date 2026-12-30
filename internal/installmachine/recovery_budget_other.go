//go:build !windows

package installmachine

import "time"

const machineRecoveryBudget = 2 * time.Minute
