// Copyright 2021 The gVisor Authors.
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
	"fmt"
	"math"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/hostsyscall"
)

func (t *syscallThread) initRequestReplyAddresses(sentryStackAddr uintptr) {
	// These are safe as these addresses are mmapped and never moved/gced.
	sentryMessage := (*syscallSentryMessage)(unsafe.Pointer(sentryStackAddr))
	stubMessage := (*syscallStubMessage)(unsafe.Pointer(sentryStackAddr + syscallStubMessageOffset))
	atomic.StoreUint32(&sentryMessage.state, 0)

	t.sentryMessage = sentryMessage
	t.stubMessage = stubMessage
}

// maskAllSignals blocks all signals.
func (t *syscallThread) maskAllSignalsAttached() {
	p := t.thread

	mask := ^uint64(0)
	if errno := hostsyscall.RawSyscallErrno6(unix.SYS_PTRACE, linux.PTRACE_SETSIGMASK, uintptr(p.tid), 8, uintptr(unsafe.Pointer(&mask)), 0, 0); errno != 0 {
		panic(fmt.Sprintf("unable to setmask: %v", errno))
	}
}

// unmaskAllSignals unblocks all signals.
func (t *syscallThread) unmaskAllSignalsAttached() error {
	p := t.thread
	mask := uint64(0)
	if errno := hostsyscall.RawSyscallErrno6(unix.SYS_PTRACE, linux.PTRACE_SETSIGMASK, uintptr(p.tid), 8, uintptr(unsafe.Pointer(&mask)), 0, 0); errno != 0 {
		return fmt.Errorf("unable to setmask: %w", errno)
	}
	return nil
}

// futexSwapUint32 wakes one waiter on addr and then sleeps on the same
// address until its value differs from val, in a single syscall.
func futexSwapUint32(addr *uint32, val uint32) unix.Errno {
	return hostsyscall.RawSyscallErrno6(unix.SYS_FUTEX, uintptr(unsafe.Pointer(addr)), linux.FUTEX_SWAP, uintptr(val), 0, uintptr(unsafe.Pointer(addr)), 0)
}

func futexWakeUint32(addr *uint32) error {
	if e := hostsyscall.RawSyscallErrno(unix.SYS_FUTEX, uintptr(unsafe.Pointer(addr)), linux.FUTEX_WAKE, 1); e != 0 {
		return fmt.Errorf("failed to FUTEX_WAKE: %v", e)
	}
	return nil
}

func futexWaitForUint32(addr *uint32, targetValue uint32) error {
	for {
		val := atomic.LoadUint32(addr)
		if val == targetValue {
			break
		}

		_, _, e := unix.Syscall6(unix.SYS_FUTEX, uintptr(unsafe.Pointer(addr)), linux.FUTEX_WAIT, uintptr(val), 0, 0, 0)
		if e != 0 && e != unix.EAGAIN && e != unix.EINTR {
			return fmt.Errorf("failed to FUTEX_WAIT: %v", e)
		}
	}
	return nil
}

// futexWaitWake waits when other side will call FUTEX_WAKE. A value of the
// futex word has to be equal to futexValue and it must not be changed.
func futexWaitWake(futexAddr *uint32, futexValue uint32) error {
	for {
		_, _, e := unix.Syscall6(unix.SYS_FUTEX, uintptr(unsafe.Pointer(futexAddr)), linux.FUTEX_WAIT, uintptr(futexValue), 0, 0, 0)
		if e == 0 {
			break
		}
		if e != unix.EAGAIN && e != unix.EINTR {
			return fmt.Errorf("failed to FUTEX_WAIT: %v", e)
		}
	}

	return nil
}

func (t *syscallThread) kickSeccompNotify() unix.Errno {
	errno := hostsyscall.RawSyscallErrno(unix.SYS_IOCTL, uintptr(t.seccompNotify.Load()),
		uintptr(linux.SECCOMP_IOCTL_NOTIF_SEND),
		uintptr(unsafe.Pointer(&t.seccompNotifyResp)))
	return errno
}

// verifySeccompNotifyFD returns an error if fd is not a seccomp listener,
// identified by virtue of returning ENOENT when no notifications are pending.
func verifySeccompNotifyFD(fd uintptr) error {
	// ioctl(2) truncates fd to 32 bits, and the Sentry seccomp filter only
	// allows non-negative FDs.
	if fd > math.MaxInt32 {
		return fmt.Errorf("invalid seccomp listener FD %d", fd)
	}
	var resp linux.SeccompNotifResp
	errno := hostsyscall.RawSyscallErrno(unix.SYS_IOCTL, fd,
		uintptr(linux.SECCOMP_IOCTL_NOTIF_SEND),
		uintptr(unsafe.Pointer(&resp)))
	if errno != unix.ENOENT {
		return fmt.Errorf("FD %d is not a seccomp listener: SECCOMP_IOCTL_NOTIF_SEND returned %v instead of ENOENT", fd, errno)
	}
	return nil
}

func (t *syscallThread) setupSeccompRing(fd int32) {
	if disableSeccompRing {
		return
	}
	setup := linux.SeccompNotifRingSetup{NrSlots: linux.SECCOMP_NOTIF_RING_MAX_SLOTS}
	if errno := hostsyscall.RawSyscallErrno(unix.SYS_IOCTL, uintptr(fd),
		uintptr(linux.SECCOMP_IOCTL_NOTIF_RING_SETUP),
		uintptr(unsafe.Pointer(&setup))); errno != 0 {
		t.thread.Debugf("PERF: failed to set up seccomp notification ring: %v", errno)
		return
	}
	addr, errno := hostsyscall.RawSyscall6(unix.SYS_MMAP, 0, uintptr(hostarch.PageSize),
		unix.PROT_READ, unix.MAP_SHARED, uintptr(fd), 0)
	if errno != 0 {
		t.thread.Debugf("PERF: failed to map seccomp notification ring: %v", errno)
		return
	}
	ring := (*linux.SeccompNotifRing)(unsafe.Pointer(addr))
	if ring.Version != linux.SECCOMP_NOTIF_RING_VERSION || ring.NrSlots == 0 || ring.NrSlots > linux.SECCOMP_NOTIF_RING_MAX_SLOTS {
		t.thread.Debugf("PERF: unexpected seccomp notification ring header: version=%d slots=%d", ring.Version, ring.NrSlots)
		hostsyscall.RawSyscallErrno(unix.SYS_MUNMAP, addr, uintptr(hostarch.PageSize), 0)
		return
	}
	t.seccompRingAddr = addr
	t.seccompRingSlots = ring.NrSlots
	t.thread.Debugf("PERF: seccomp notification ring enabled (%d slots)", ring.NrSlots)
	if disableSeccompRingReplyWait {
		return
	}
	// A reply with no pending notification returns ENOENT if the ioctl is
	// supported, and ENOTTY otherwise.
	var resp linux.SeccompNotifResp
	errno = hostsyscall.RawSyscallErrno(unix.SYS_IOCTL, uintptr(fd),
		uintptr(linux.SECCOMP_IOCTL_NOTIF_RING_REPLY_WAIT),
		uintptr(unsafe.Pointer(&resp)))
	if errno == unix.ENOENT {
		t.seccompRingReplyWait = true
		t.thread.Debugf("PERF: seccomp notification ring reply-wait enabled")
	} else {
		t.thread.Debugf("PERF: seccomp notification ring reply-wait unavailable: %v", errno)
	}
}

// replyAndWaitSeccompNotify replies to the pending notification and waits for
// the next ring event in one ioctl, then records the new event ID.
func (t *syscallThread) replyAndWaitSeccompNotify() error {
	for {
		errno := hostsyscall.RawSyscallErrno(unix.SYS_IOCTL, uintptr(t.seccompNotify.Load()),
			uintptr(linux.SECCOMP_IOCTL_NOTIF_RING_REPLY_WAIT),
			uintptr(unsafe.Pointer(&t.seccompNotifyResp)))
		switch errno {
		case 0, unix.EINTR:
			// On EINTR the reply was still delivered; just wait for the next
			// event.
			return t.waitForSeccompNotifyRing()
		case unix.ENOENT:
			// The notification was interrupted before the reply arrived; the
			// kernel will reissue it with a new ID.
			if err := t.waitForSeccompNotify(); err != nil {
				return fmt.Errorf("failed resynchronizing seccomp notify: %w", err)
			}
		default:
			t.kill()
			return fmt.Errorf("failed replying and waiting for seccomp notify: %w", errno)
		}
	}
}

// waitForSeccompNotifyRing waits for the next notification to be published to
// the shared ring and records its ID in seccompNotifyResp.
func (t *syscallThread) waitForSeccompNotifyRing() error {
	ring := (*linux.SeccompNotifRing)(unsafe.Pointer(t.seccompRingAddr))
	for {
		for i := uint32(0); i < t.seccompRingSlots; i++ {
			ev := &ring.Events[i]
			if atomic.LoadUint32(&ev.State) != linux.SECCOMP_NOTIF_RING_READY {
				continue
			}
			t.seccompNotifyResp.ID = ev.ID
			return nil
		}
		pfd := linux.PollFD{
			FD:     t.seccompNotify.Load(),
			Events: linux.POLLIN | linux.POLLRDNORM,
		}
		errno := hostsyscall.RawSyscallErrno6(unix.SYS_PPOLL, uintptr(unsafe.Pointer(&pfd)), 1, 0, 0, 0, 0)
		if errno == 0 {
			continue
		}
		if (errno == unix.EINTR || errno == unix.ENOENT) && t.subproc.alive() {
			continue
		}
		t.kill()
		return fmt.Errorf("failed waiting for seccomp notify ring: %w", errno)
	}
}

func (t *syscallThread) waitForSeccompNotify() error {
	if t.seccompRingAddr != 0 {
		return t.waitForSeccompNotifyRing()
	}
	for {
		req := linux.SeccompNotif{}
		errno := hostsyscall.RawSyscallErrno(unix.SYS_IOCTL, uintptr(t.seccompNotify.Load()),
			uintptr(linux.SECCOMP_IOCTL_NOTIF_RECV),
			uintptr(unsafe.Pointer(&req)))
		if errno == 0 {
			t.seccompNotifyResp.ID = req.ID
			break
		}
		// ENOENT: the stub thread's notifying syscall was interrupted between
		// the wakeup and the lookup (by the cgroup freezer, say, which kicks
		// every task out of its waits). The syscall restarts and the kernel
		// issues a new notification for it, as notifySeccompThread already
		// expects for SEND: wait for that one.
		if (errno == unix.EINTR || errno == unix.ENOENT) && t.subproc.alive() {
			continue
		}
		t.kill()
		return fmt.Errorf("failed getting response from syscall thread : %w", errno)
	}
	return nil
}
