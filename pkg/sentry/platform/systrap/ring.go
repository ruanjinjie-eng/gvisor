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

package systrap

import (
	"errors"
	"os"
	"structs"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/platform"
	"gvisor.dev/gvisor/pkg/sentry/platform/systrap/sysmsg"
)

// prSysDispatchRing is PR_SYS_DISPATCH_RING, the PR_SET_SYSCALL_USER_DISPATCH
// mode in which intercepted syscalls are published to a user-provided ring
// page instead of raising SIGSYS.
const prSysDispatchRing = 4

var disableSUDRing = os.Getenv("GVISOR_DISABLE_SUD_RING") != "" || !sudRingSupported

// ringWaitTimeout bounds a single futex wait on the ring page so that a lost
// wakeup cannot stall the context forever.
const ringWaitTimeout = 10 * time.Millisecond

// sudRing mirrors struct sud_ring from the host kernel uapi.
type sudRing struct {
	_ structs.HostLayout

	evtSeq uint32
	rplSeq uint32
	scno   uint64
	args   [6]uint64
	ip     uint64
	result int64
}

// ringSession is the Sentry-side state for a context executing under the SUD
// ring protocol.
type ringSession struct {
	active        bool
	pending       bool
	sentryChanged bool
	ring          *sudRing
	sc            *sharedContext
	seq           uint32
	snapshot      arch.Registers
}

// ringPageForThread returns the ring page for the given stub thread, or nil if
// the thread has no ring page.
func (s *subprocess) ringPageForThread(threadID uint32) *sudRing {
	if s.ringRegion == 0 || threadID >= s.ringPageCount {
		return nil
	}
	addr := s.ringRegion + uintptr(threadID)*hostarch.PageSize
	return (*sudRing)(unsafe.Pointer(addr))
}

// futexWaitSharedUint32 waits until *addr differs from val, or timeout elapses.
func futexWaitSharedUint32(addr *uint32, val uint32, timeout time.Duration) error {
	ts := unix.NsecToTimespec(timeout.Nanoseconds())
	_, _, e := unix.Syscall6(unix.SYS_FUTEX, uintptr(unsafe.Pointer(addr)), linux.FUTEX_WAIT, uintptr(val), uintptr(unsafe.Pointer(&ts)), 0, 0)
	if e == 0 || e == unix.EAGAIN || e == unix.EINTR || e == unix.ETIMEDOUT {
		return nil
	}
	return e
}

func (c *platformContext) ringStart(sc *sharedContext, ring *sudRing, seq uint32, ac *arch.Context64) {
	c.ac = ac
	c.ring = ringSession{
		active: true,
		ring:   ring,
		sc:     sc,
		seq:    seq,
	}
}

func (c *platformContext) ringClear() {
	c.ring = ringSession{}
}

// ringCanReply returns true if the Sentry's changes to ac can be conveyed by
// writing only the syscall result to the ring page.
func (c *platformContext) ringCanReply(ac *arch.Context64) bool {
	r := &c.ring
	if !r.active || !r.pending || r.sentryChanged || c.needRestoreFPState {
		return false
	}
	if r.sc.state() != sysmsg.ContextStateRing {
		return false
	}
	return ringOnlyReturnChanged(ac, &r.snapshot)
}

func (c *platformContext) ringReply(ac *arch.Context64) {
	r := &c.ring
	atomic.StoreInt64(&r.ring.result, int64(ac.Return()))
	atomic.StoreUint32(&r.ring.rplSeq, r.seq)
	_ = futexWakeUint32(&r.ring.rplSeq)
}

// ringAbort forces the stub thread out of the SUD ring wait (or stops it if it
// left the ring on its own) and, if merge is set, combines the Sentry's
// register state in ac with the stub thread's live register state.
func (c *platformContext) ringAbort(ac *arch.Context64, merge bool) *platform.ContextError {
	r := &c.ring
	if !r.active {
		return nil
	}
	if ac == nil {
		ac = c.ac
	}
	sc := r.sc
	s := sc.subprocess
	for {
		if s.dead.Load() {
			c.ringClear()
			return errDeadSubprocessContext
		}
		if sc.state() != sysmsg.ContextStateRing {
			break
		}
		sc.disableSentryFastPath()
		sc.setInterrupt()
		if _, err := sc.interruptStub(); err != nil {
			switch err {
			case errDeadSubprocess:
				c.ringClear()
				return errDeadSubprocessContext
			case errStubThreadGone:
				s.kill()
				c.ringClear()
				return errDeadSubprocessContext
			case errNoStubThread:
				// The context is between threads; wait for the state to
				// change or for a stub thread to appear.
			default:
				c.ringClear()
				return corruptedSharedMemoryErr(err.Error())
			}
		}
		if err := sc.sleepOnState(sysmsg.ContextStateRing); err != nil {
			c.ringClear()
			if errors.Is(err, errDeadSubprocess) {
				return errDeadSubprocessContext
			}
			return corruptedSharedMemoryErr(err.Error())
		}
	}
	sc.clearInterrupt()
	if merge && ac != nil {
		if r.sentryChanged {
			// FullStateChanged gave the Sentry authoritative state.
			c.needToPullFullState = false
		} else if r.pending {
			ringMergeRegs(ac, &r.snapshot, sc)
			saveFPState(sc, ac)
			c.needToPullFullState = false
		} else {
			ac.StateData().Regs.PtraceRegs = sc.shared.Regs
			s.retrieveArchSpecificState(sc.shared, ac)
			saveFPState(sc, ac)
			c.needToPullFullState = false
		}
	}
	c.ringClear()
	return nil
}

// ringWaitLoop waits for the next event from the stub thread: either a syscall
// event written to the ring page or a state transition out of the ring.
func (s *subprocess) ringWaitLoop(c *platformContext, ac *arch.Context64) (bool, bool, hostarch.AccessType, *platform.ContextError) {
	r := &c.ring
	ctx := r.sc
	for {
		if s.dead.Load() {
			c.ringClear()
			return false, false, hostarch.NoAccess, errDeadSubprocessContext
		}
		if st := ctx.state(); st != sysmsg.ContextStateRing {
			c.ringClear()
			return s.finishContextState(c, ac, ctx, st, true)
		}
		ev := atomic.LoadUint32(&r.ring.evtSeq)
		if ev != r.seq {
			// The stub bumps evtSeq when it leaves the ring, so make sure
			// the context is still parked on the ring before using the
			// event fields.
			if ctx.state() != sysmsg.ContextStateRing {
				continue
			}
			scno := atomic.LoadUint64(&r.ring.scno)
			var args [6]uint64
			for i := range args {
				args[i] = atomic.LoadUint64(&r.ring.args[i])
			}
			ip := atomic.LoadUint64(&r.ring.ip)
			if ctx.state() != sysmsg.ContextStateRing {
				continue
			}
			r.seq = ev
			r.pending = true
			ringApplyEvent(ac, scno, args, ip)
			r.snapshot = ac.StateData().Regs
			return true, false, hostarch.NoAccess, nil
		}
		// Spin briefly like the stub fast path so a tight syscall loop
		// does not pay a futex sleep and wakeup per system call.
		spinDeadline := cputicks() + int64(deepSleepTimeout)
		for cputicks() < spinDeadline {
			if s.dead.Load() {
				c.ringClear()
				return false, false, hostarch.NoAccess, errDeadSubprocessContext
			}
			if ctx.state() != sysmsg.ContextStateRing {
				break
			}
			if atomic.LoadUint32(&r.ring.evtSeq) != r.seq {
				break
			}
			yield()
		}
		if ctx.state() != sysmsg.ContextStateRing || atomic.LoadUint32(&r.ring.evtSeq) != r.seq {
			continue
		}
		if err := futexWaitSharedUint32(&r.ring.evtSeq, r.seq, ringWaitTimeout); err != nil {
			c.ringClear()
			return false, false, hostarch.NoAccess, corruptedSharedMemoryErr(err.Error())
		}
	}
}
