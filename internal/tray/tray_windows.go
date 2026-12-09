//go:build windows

package tray

import (
	"context"
	"encoding/binary"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modUser32   = windows.NewLazySystemDLL("user32.dll")
	modShell32  = windows.NewLazySystemDLL("shell32.dll")
	modKernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procGetModuleHandleW         = modKernel32.NewProc("GetModuleHandleW")
	procGetConsoleWindow         = modKernel32.NewProc("GetConsoleWindow")
	procGetConsoleProcessList    = modKernel32.NewProc("GetConsoleProcessList")
	procFreeConsole              = modKernel32.NewProc("FreeConsole")
	procRegisterClassExW         = modUser32.NewProc("RegisterClassExW")
	procRegisterWindowMessageW   = modUser32.NewProc("RegisterWindowMessageW")
	procCreateWindowExW          = modUser32.NewProc("CreateWindowExW")
	procDestroyWindow            = modUser32.NewProc("DestroyWindow")
	procDefWindowProcW           = modUser32.NewProc("DefWindowProcW")
	procShowWindow               = modUser32.NewProc("ShowWindow")
	procGetMessageW              = modUser32.NewProc("GetMessageW")
	procTranslateMessage        = modUser32.NewProc("TranslateMessage")
	procDispatchMessageW        = modUser32.NewProc("DispatchMessageW")
	procPostQuitMessage         = modUser32.NewProc("PostQuitMessage")
	procPostMessageW            = modUser32.NewProc("PostMessageW")
	procCreatePopupMenu         = modUser32.NewProc("CreatePopupMenu")
	procAppendMenuW             = modUser32.NewProc("AppendMenuW")
	procTrackPopupMenu          = modUser32.NewProc("TrackPopupMenu")
	procDestroyMenu             = modUser32.NewProc("DestroyMenu")
	procGetCursorPos            = modUser32.NewProc("GetCursorPos")
	procSetForegroundWindow     = modUser32.NewProc("SetForegroundWindow")
	procCreateIconFromResourceEx = modUser32.NewProc("CreateIconFromResourceEx")
	procDestroyIcon             = modUser32.NewProc("DestroyIcon")
	procMessageBoxW             = modUser32.NewProc("MessageBoxW")
	procShellNotifyIconW        = modShell32.NewProc("Shell_NotifyIconW")
)

const (
	wmDestroy     = 0x0002
	wmCommand     = 0x0111
	wmApp         = 0x8000
	wmTrayIcon    = wmApp + 1
	wmTrayRefresh = wmApp + 2
	wmTrayBalloon = wmApp + 3
	wmLButtonUp   = 0x0202
	wmRButtonUp   = 0x0205

	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004
	nifInfo    = 0x00000010
	niifInfo   = 0x00000001

	mfString      = 0x00000000
	mfGrayed      = 0x00000001
	mfSeparator   = 0x00000800
	tpmRightAlign = 0x0008
	tpmBottomAlign = 0x0020
	tpmReturnCmd  = 0x0100

	cmdProbeIPv6   = 1001
	cmdOpenDir     = 1002
	cmdOpenHub     = 1003
	cmdQuit        = 1004
	cmdUninstall   = 1005
	cmdCheckUpdate = 1006

	mbOK              = 0x00000000
	mbYesNo           = 0x00000004
	mbIconError       = 0x00000010
	mbIconWarning     = 0x00000030
	mbIconInformation = 0x00000040
	mbDefButton2      = 0x00000100
	mbTopMost         = 0x00040000
	idYes             = 6
)

type wndClassExW struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   windows.Handle
	Icon       windows.Handle
	Cursor     windows.Handle
	Background windows.Handle
	MenuName   *uint16
	ClassName  *uint16
	IconSm     windows.Handle
}

type point struct {
	X int32
	Y int32
}

type msg struct {
	Hwnd    windows.Handle
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      point
}

type notifyIconDataW struct {
	Size             uint32
	Hwnd             windows.Handle
	ID               uint32
	Flags            uint32
	CallbackMessage  uint32
	Icon             windows.Handle
	Tip              [128]uint16
	State            uint32
	StateMask        uint32
	Info             [256]uint16
	TimeoutOrVersion uint32
	InfoTitle        [64]uint16
	InfoFlags        uint32
	GuidItem         windows.GUID
	BalloonIcon      windows.Handle
}

type trayRunner struct {
	ctx              context.Context
	cb               Callbacks
	hwnd             windows.Handle
	icons            [3]windows.Handle
	wmTaskbarCreated uint32

	mu            sync.RWMutex
	snap          Snapshot
	pendingToastT string
	pendingToastB string
}

var (
	activeTrayMu sync.Mutex
	activeTray   *trayRunner
)

// DetachConsoleIfOwned hides and detaches the Windows console window when this process
// owns its console (e.g. launched via Registry Run, Startup shortcut, or double-click)
// so no terminal / Windows Terminal window hangs open alongside the System Tray.
// When run interactively inside an existing PowerShell/cmd window (process count > 1),
// the parent console is left untouched.
func DetachConsoleIfOwned() {
	hwnd, _, _ := procGetConsoleWindow.Call()
	if hwnd == 0 {
		return
	}
	var pids [2]uint32
	n, _, _ := procGetConsoleProcessList.Call(uintptr(unsafe.Pointer(&pids[0])), 2)
	if n <= 1 {
		_, _, _ = procShowWindow.Call(hwnd, 0) // SW_HIDE
		_, _, _ = procFreeConsole.Call()
	}
}

// Run starts a pure-Go native Win32 System Tray icon loop (CGO_ENABLED=0) until ctx is cancelled or user quits.
func Run(ctx context.Context, cb Callbacks) error {
	errCh := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		errCh <- runMessageLoop(ctx, cb)
	}()
	return <-errCh
}

func runMessageLoop(ctx context.Context, cb Callbacks) error {
	r := &trayRunner{
		ctx: ctx,
		cb:  cb,
		snap: Snapshot{
			Color:       StateYellow,
			Tooltip:     "v6node Exit — Đang khởi động...",
			StatusLine:  "v6node Exit — Đang kết nối...",
			NetworkLine: "Đang kiểm tra mạng...",
			TrafficLine: "Kết nối: 0",
			QuitLabel:   "Thoát khay hệ thống",
		},
	}

	r.icons[StateRed] = createSolidCircleIcon(0xEF, 0x44, 0x44)
	r.icons[StateYellow] = createSolidCircleIcon(0xF5, 0x9E, 0x0B)
	r.icons[StateGreen] = createSolidCircleIcon(0x10, 0xB9, 0x81)
	defer func() {
		for _, ic := range r.icons {
			if ic != 0 {
				_, _, _ = procDestroyIcon.Call(uintptr(ic))
			}
		}
	}()

	hInst, _, _ := procGetModuleHandleW.Call(0)
	className, _ := windows.UTF16PtrFromString("V6NodeExitTrayClass")
	winTitle, _ := windows.UTF16PtrFromString("v6node-exit-tray")
	tbMsgName, _ := windows.UTF16PtrFromString("TaskbarCreated")
	tbMsg, _, _ := procRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(tbMsgName)))
	r.wmTaskbarCreated = uint32(tbMsg)

	activeTrayMu.Lock()
	activeTray = r
	activeTrayMu.Unlock()
	defer func() {
		activeTrayMu.Lock()
		if activeTray == r {
			activeTray = nil
		}
		activeTrayMu.Unlock()
	}()

	wc := wndClassExW{
		Size:      uint32(unsafe.Sizeof(wndClassExW{})),
		WndProc:   syscall.NewCallback(trayWndProc),
		Instance:  windows.Handle(hInst),
		ClassName: className,
	}
	_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	hwndRaw, _, err := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(winTitle)),
		0, 0, 0, 0, 0,
		0, 0, hInst, 0,
	)
	if hwndRaw == 0 {
		return fmt.Errorf("CreateWindowExW failed: %w", err)
	}
	r.hwnd = windows.Handle(hwndRaw)
	defer func() {
		r.deleteIcon()
		_, _, _ = procDestroyWindow.Call(uintptr(r.hwnd))
	}()

	// Show tray icon immediately so boot never appears stuck while daemon/network initializes
	r.addOrModifyIcon(nimAdd, "", "")

	// Background status refresher & context shutdown watcher
	pollDone := make(chan struct{})
	go func() {
		defer close(pollDone)
		if cb.FetchStatus != nil && ctx.Err() == nil {
			r.setSnap(cb.FetchStatus(ctx))
			_, _, _ = procPostMessageW.Call(uintptr(r.hwnd), wmTrayRefresh, 0, 0)
		}
		t := time.NewTicker(4 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				_, _, _ = procPostMessageW.Call(uintptr(r.hwnd), wmDestroy, 0, 0)
				return
			case <-t.C:
				if cb.FetchStatus != nil {
					r.setSnap(cb.FetchStatus(ctx))
					_, _, _ = procPostMessageW.Call(uintptr(r.hwnd), wmTrayRefresh, 0, 0)
				}
			}
		}
	}()

	var m msg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
	return nil
}

func (r *trayRunner) setSnap(s Snapshot) {
	if s.QuitLabel == "" {
		s.QuitLabel = "Thoát khay hệ thống"
	}
	r.mu.Lock()
	r.snap = s
	r.mu.Unlock()
}

func (r *trayRunner) getSnap() Snapshot {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.snap
}

func (r *trayRunner) addOrModifyIcon(action uint32, balloonTitle, balloonBody string) {
	snap := r.getSnap()
	var nid notifyIconDataW
	nid.Size = uint32(unsafe.Sizeof(nid))
	nid.Hwnd = r.hwnd
	nid.ID = 1
	nid.Flags = nifMessage | nifIcon | nifTip
	nid.CallbackMessage = wmTrayIcon
	nid.Icon = r.icons[snap.Color]
	copyUTF16(nid.Tip[:], snap.Tooltip)
	if balloonBody != "" {
		nid.Flags |= nifInfo
		nid.InfoFlags = niifInfo
		copyUTF16(nid.InfoTitle[:], balloonTitle)
		copyUTF16(nid.Info[:], balloonBody)
	}
	_, _, _ = procShellNotifyIconW.Call(uintptr(action), uintptr(unsafe.Pointer(&nid)))
}

func (r *trayRunner) deleteIcon() {
	var nid notifyIconDataW
	nid.Size = uint32(unsafe.Sizeof(nid))
	nid.Hwnd = r.hwnd
	nid.ID = 1
	_, _, _ = procShellNotifyIconW.Call(uintptr(nimDelete), uintptr(unsafe.Pointer(&nid)))
}

func (r *trayRunner) showPopupMenu() {
	snap := r.getSnap()
	hMenuRaw, _, _ := procCreatePopupMenu.Call()
	if hMenuRaw == 0 {
		return
	}
	hMenu := windows.Handle(hMenuRaw)
	defer func() { _, _, _ = procDestroyMenu.Call(uintptr(hMenu)) }()

	appendItem := func(flags uint32, id uintptr, text string) {
		var ptr uintptr
		if text != "" {
			u, _ := windows.UTF16PtrFromString(text)
			ptr = uintptr(unsafe.Pointer(u))
		}
		_, _, _ = procAppendMenuW.Call(uintptr(hMenu), uintptr(flags), id, ptr)
	}

	appendItem(mfString|mfGrayed, 0, snap.StatusLine)
	if snap.NetworkLine != "" {
		appendItem(mfString|mfGrayed, 0, snap.NetworkLine)
	}
	if snap.TrafficLine != "" {
		appendItem(mfString|mfGrayed, 0, snap.TrafficLine)
	}
	appendItem(mfSeparator, 0, "")
	appendItem(mfString, cmdProbeIPv6, "Kiểm tra IPv6 ngay")
	if r.cb.OnCheckUpdate != nil {
		appendItem(mfString, cmdCheckUpdate, "Kiểm tra && Cập nhật phiên bản")
	}
	if snap.DataDir != "" {
		appendItem(mfString, cmdOpenDir, "Mở thư mục cấu hình && Logs")
	}
	if snap.HubURL != "" {
		appendItem(mfString, cmdOpenHub, "Mở Web UI Central Hub")
	}
	appendItem(mfSeparator, 0, "")
	if r.cb.OnUninstall != nil {
		appendItem(mfString, cmdUninstall, "Gỡ cài đặt v6node Exit...")
	}
	appendItem(mfString, cmdQuit, snap.QuitLabel)

	var pt point
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWindow.Call(uintptr(r.hwnd))

	cmd, _, _ := procTrackPopupMenu.Call(
		uintptr(hMenu),
		uintptr(tpmRightAlign|tpmBottomAlign|tpmReturnCmd),
		uintptr(pt.X),
		uintptr(pt.Y),
		0,
		uintptr(r.hwnd),
		0,
	)
	r.handleCommand(uint32(cmd))
}

func (r *trayRunner) handleCommand(cmd uint32) {
	snap := r.getSnap()
	switch cmd {
	case cmdProbeIPv6:
		if r.cb.OnProbeIPv6 != nil {
			go func() {
				msgText := r.cb.OnProbeIPv6(r.ctx)
				if r.cb.FetchStatus != nil {
					r.setSnap(r.cb.FetchStatus(r.ctx))
				}
				r.mu.Lock()
				r.pendingToastT = "v6node Exit — Kiểm tra IPv6"
				r.pendingToastB = msgText
				r.mu.Unlock()
				_, _, _ = procPostMessageW.Call(uintptr(r.hwnd), wmTrayBalloon, 0, 0)
			}()
		}
	case cmdCheckUpdate:
		if r.cb.OnCheckUpdate != nil {
			go func() {
				msgText := r.cb.OnCheckUpdate(r.ctx)
				r.mu.Lock()
				r.pendingToastT = "v6node Exit — Cập nhật phiên bản"
				r.pendingToastB = msgText
				r.mu.Unlock()
				_, _, _ = procPostMessageW.Call(uintptr(r.hwnd), wmTrayBalloon, 0, 0)
			}()
		}
	case cmdOpenDir:
		if snap.DataDir != "" {
			_ = exec.Command("explorer.exe", snap.DataDir).Start()
		}
	case cmdOpenHub:
		if strings.HasPrefix(snap.HubURL, "http://") || strings.HasPrefix(snap.HubURL, "https://") {
			_ = exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", snap.HubURL).Start()
		}
	case cmdUninstall:
		if r.cb.OnUninstall != nil {
			go func() {
				confirmed := showMessageBox(
					"Gỡ cài đặt v6node Exit",
					"Bạn có chắc muốn gỡ hoàn toàn v6node Exit khỏi máy Windows này?\n\nHệ thống sẽ:\n- Dừng và gỡ Windows Service 'v6node-exit' (nếu có)\n- Xóa mục tự khởi động cùng Windows\n- Xóa thư mục dữ liệu và file v6node.exe",
					mbYesNo|mbIconWarning|mbDefButton2|mbTopMost,
				) == idYes
				if !confirmed {
					return
				}
				cancelled, err := r.cb.OnUninstall()
				if cancelled {
					return
				}
				if err != nil {
					showMessageBox(
						"Gỡ cài đặt v6node Exit — Lỗi",
						"Không thể hoàn tất gỡ cài đặt:\n\n"+err.Error(),
						mbOK|mbIconError|mbTopMost,
					)
					return
				}
				if r.cb.OnQuit != nil {
					r.cb.OnQuit()
				}
				_, _, _ = procPostMessageW.Call(uintptr(r.hwnd), wmDestroy, 0, 0)
			}()
		}
	case cmdQuit:
		if r.cb.OnQuit != nil {
			r.cb.OnQuit()
		}
		_, _, _ = procPostQuitMessage.Call(0)
	}
}

// ShowInfoBox displays a top-most native Windows information dialog.
func ShowInfoBox(title, body string) {
	showMessageBox(title, body, mbOK|mbIconInformation|mbTopMost)
}

// ShowErrorBox displays a top-most native Windows error dialog.
func ShowErrorBox(title, body string) {
	showMessageBox(title, body, mbOK|mbIconError|mbTopMost)
}

func showMessageBox(title, body string, flags uint32) int32 {
	tPtr, _ := windows.UTF16PtrFromString(title)
	bPtr, _ := windows.UTF16PtrFromString(body)
	ret, _, _ := procMessageBoxW.Call(
		0,
		uintptr(unsafe.Pointer(bPtr)),
		uintptr(unsafe.Pointer(tPtr)),
		uintptr(flags),
	)
	return int32(ret)
}

func trayWndProc(hwnd windows.Handle, uMsg uint32, wParam, lParam uintptr) uintptr {
	activeTrayMu.Lock()
	r := activeTray
	activeTrayMu.Unlock()

	if r != nil {
		if r.wmTaskbarCreated != 0 && uMsg == r.wmTaskbarCreated {
			r.addOrModifyIcon(nimAdd, "", "")
			return 0
		}
		switch uMsg {
		case wmTrayIcon:
			if lParam == wmRButtonUp || lParam == wmLButtonUp {
				r.showPopupMenu()
				return 0
			}
		case wmTrayRefresh:
			r.addOrModifyIcon(nimModify, "", "")
			return 0
		case wmTrayBalloon:
			r.mu.Lock()
			t, b := r.pendingToastT, r.pendingToastB
			r.pendingToastT, r.pendingToastB = "", ""
			r.mu.Unlock()
			r.addOrModifyIcon(nimModify, t, b)
			return 0
		case wmCommand:
			r.handleCommand(uint32(wParam & 0xFFFF))
			return 0
		case wmDestroy:
			_, _, _ = procPostQuitMessage.Call(0)
			return 0
		}
	}
	ret, _, _ := procDefWindowProcW.Call(uintptr(hwnd), uintptr(uMsg), wParam, lParam)
	return ret
}

func copyUTF16(dst []uint16, s string) {
	u, err := windows.UTF16FromString(s)
	if err != nil {
		return
	}
	if len(u) > len(dst) {
		u = u[:len(dst)]
		u[len(u)-1] = 0
	}
	copy(dst, u)
}

// createSolidCircleIcon builds a crisp 16x16 32-bit BGRA Win32 HICON in memory (zero external .ico assets).
func createSolidCircleIcon(r, g, b byte) windows.Handle {
	const w, h = 16, 16
	// BITMAPINFOHEADER (40 bytes) + 16x16 BGRA pixels (1024 bytes) + 16x4 AND mask (64 bytes)
	buf := make([]byte, 40+w*h*4+h*4)
	binary.LittleEndian.PutUint32(buf[0:4], 40)         // biSize
	binary.LittleEndian.PutUint32(buf[4:8], w)          // biWidth
	binary.LittleEndian.PutUint32(buf[8:12], h*2)       // biHeight (XOR + AND)
	binary.LittleEndian.PutUint16(buf[12:14], 1)        // biPlanes
	binary.LittleEndian.PutUint16(buf[14:16], 32)       // biBitCount
	binary.LittleEndian.PutUint32(buf[20:24], w*h*4)    // biSizeImage

	cx, cy := 7.5, 7.5
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			dx := float64(x) - cx
			dy := float64(y) - cy
			dist2 := dx*dx + dy*dy
			off := 40 + (y*w+x)*4
			if dist2 <= 42.0 { // filled circle radius ~6.5px with crisp dark border
				if dist2 >= 30.0 {
					buf[off+0] = b / 2
					buf[off+1] = g / 2
					buf[off+2] = r / 2
					buf[off+3] = 255
				} else {
					buf[off+0] = b
					buf[off+1] = g
					buf[off+2] = r
					buf[off+3] = 255
				}
			}
		}
	}
	hIcon, _, _ := procCreateIconFromResourceEx.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		1, // fIcon = TRUE
		0x00030000,
		w, h, 0,
	)
	return windows.Handle(hIcon)
}
