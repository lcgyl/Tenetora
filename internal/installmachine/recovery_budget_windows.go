//go:build windows

package installmachine

import "time"

// Native durable publication and reverse-order participant cleanup on Windows
// can exceed two minutes on an ordinary notebook. Keep recovery bounded and
// inside the existing ten-minute upgrade worker deadline.
const machineRecoveryBudget = 5 * time.Minute
