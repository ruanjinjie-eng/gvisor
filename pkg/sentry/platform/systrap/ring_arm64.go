// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build arm64
// +build arm64

package systrap

import (
	"gvisor.dev/gvisor/pkg/sentry/arch"
)

const sudRingSupported = true

// ringApplyEvent installs a syscall event published by the host kernel into
// ac.
func ringApplyEvent(ac *arch.Context64, scno uint64, args [6]uint64, ip uint64) {
	st := ac.StateData()
	for i := range args {
		st.Regs.Regs[i] = args[i]
	}
	st.Regs.Regs[8] = scno
	st.Regs.Pc = ip
	st.OrigR0 = args[0]
}

// ringOnlyReturnChanged returns true if only x0 differs from snap.
func ringOnlyReturnChanged(ac *arch.Context64, snap *arch.Registers) bool {
	cur := &ac.StateData().Regs
	if cur.Sp != snap.Sp || cur.Pc != snap.Pc || cur.Pstate != snap.Pstate || cur.TPIDR_EL0 != snap.TPIDR_EL0 {
		return false
	}
	for i := 1; i < 31; i++ {
		if cur.Regs[i] != snap.Regs[i] {
			return false
		}
	}
	return true
}

// ringMergeRegs merges the stub thread's live registers into ac, keeping the
// Sentry's changes. x0 always keeps the Sentry's value because the kernel's
// abort path overwrites the live x0 with -EINTR.
func ringMergeRegs(ac *arch.Context64, snap *arch.Registers, sc *sharedContext) {
	cur := &ac.StateData().Regs
	live := &sc.shared.Regs
	for i := 1; i < 31; i++ {
		if cur.Regs[i] == snap.Regs[i] {
			cur.Regs[i] = live.Regs[i]
		}
	}
	if cur.Sp == snap.Sp {
		cur.Sp = live.Sp
	}
	if cur.Pc == snap.Pc {
		cur.Pc = live.Pc
	}
	if cur.Pstate == snap.Pstate {
		cur.Pstate = live.Pstate
	}
	if cur.TPIDR_EL0 == snap.TPIDR_EL0 {
		cur.TPIDR_EL0 = sc.shared.TLS
	}
}
